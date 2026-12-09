"""Real-time Modbus/TCP IDS sensor (root namespace, sniffs the OVS mirror port).

scapy AsyncSniffer -> queue -> worker thread: parse ADUs (same parser as offline),
per-(client, server) deque of 32 ADUs, every 8 new ADUs run the hybrid model on CPU.
If p_attack = 1 - p_benign >= threshold: append alert + call the mitigator in-process.
"""

from __future__ import annotations

import argparse
import json
import logging
import queue
import time
from collections import defaultdict, deque
from pathlib import Path

import numpy as np
import torch

from otshield.config import (
    REPO_ROOT,
    append_jsonl,
    atomic_write_json,
    get_runtime_paths,
    load_config,
    read_json,
    read_jsonl,
)
from otshield.data.parse import parse_modbus_payload
from otshield.data.windows import build_single_window
from otshield.mitigate import mitigator
from otshield.mitigate.policy import TIER3
from otshield.model.hybrid import OTShieldModel
from otshield.model.train import encode_fcs

log = logging.getLogger("sensor")


class Detector:
    def __init__(self, models_dir: Path, variant: str = "hybrid"):
        torch.set_num_threads(2)
        with open(models_dir / "meta.json", encoding="utf-8") as fh:
            self.meta = json.load(fh)
        ckpt = torch.load(models_dir / f"{variant}.pt", map_location="cpu", weights_only=False)
        self.model = OTShieldModel(**ckpt["model_kwargs"])
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()
        self.classes = self.meta["classes"]
        self.mean = np.array(self.meta["num_mean"], dtype=np.float32)
        self.std = np.array(self.meta["num_std"], dtype=np.float32)

    @torch.no_grad()
    def predict(self, adus: list[dict]) -> np.ndarray:
        wb, wn, wf, _ = build_single_window(adus)
        xb = torch.from_numpy(wb[None].astype(np.int64))
        xn = torch.from_numpy(((wn - self.mean) / self.std)[None].astype(np.float32))
        xf = torch.from_numpy(encode_fcs(wf[None], self.meta["fc_vocab"]))
        return torch.softmax(self.model(xb, xn, xf), dim=-1)[0].numpy()


class Sensor:
    def __init__(self, iface: str, detector: Detector, mode: str, threshold: float, dry_run: bool):
        cfg = load_config()
        self.iface = iface
        self.det = detector
        self.threshold = threshold
        self.win = int(cfg["data"]["window_size"])
        self.stride = int(cfg["data"]["stride"])
        self.plc_port = int(cfg["network"]["plc_port"])
        self.paths = get_runtime_paths()
        self.mit = mitigator.init(mode, dry_run=dry_run)
        self.q: queue.Queue = queue.Queue(maxsize=200_000)
        self.convs: dict[tuple[str, str], deque] = defaultdict(lambda: deque(maxlen=self.win))
        self.new_count: dict[tuple[str, str], int] = defaultdict(int)
        self.stats = {"packets": 0, "adus": 0, "windows": 0, "alerts": 0, "dropped": 0, "lat_ms": []}
        # explainability feed for the demo UI: every decision (benign too) + what the model saw per conversation
        self.feed: deque = deque(maxlen=40)
        self.conv_view: dict[str, dict] = {}
        self.started = time.time()
        self._release_seen = 0

    # -- capture thread --------------------------------------------------------
    def _on_packet(self, pkt) -> None:
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            self.stats["dropped"] += 1

    # -- worker ------------------------------------------------------------------
    def _process(self, pkt) -> None:
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether

        if IP not in pkt:
            # The OVS mirror port has no link type scapy can guess -> decode the raw frame as Ethernet
            pkt = Ether(bytes(pkt))
        if IP not in pkt or TCP not in pkt:
            return
        ip, tcp = pkt[IP], pkt[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            return
        self.stats["packets"] += 1
        adus = parse_modbus_payload(
            payload,
            ts=float(pkt.time),
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            tcp_flags_int=int(tcp.flags),
            plc_port=self.plc_port,
        )
        for adu in adus:
            self.stats["adus"] += 1
            key = (adu["src_ip"], adu["dst_ip"]) if adu["direction"] == 0 else (adu["dst_ip"], adu["src_ip"])
            dq = self.convs[key]
            dq.append(adu)
            self.new_count[key] += 1
            if len(dq) == self.win and self.new_count[key] >= self.stride:
                self.new_count[key] = 0
                self._infer(key, list(dq))

    def _infer(self, key: tuple[str, str], adus: list[dict]) -> None:
        client, server = key
        if self.mit.tier_of(client) >= TIER3:
            return  # already isolated
        t_inf = time.perf_counter()
        probs = self.det.predict(adus)
        infer_ms = (time.perf_counter() - t_inf) * 1000.0
        self.stats["windows"] += 1
        p_attack = float(1.0 - probs[0])
        top = self.det.classes[int(np.argmax(probs))]
        rec = {"ts": time.time(), "src": client, "dst": server, "cls": top, "p": round(p_attack, 4),
               "probs": {c: round(float(v), 4) for c, v in zip(self.det.classes, probs)}, "infer_ms": round(infer_ms, 2)}
        self.feed.append(rec)
        # the 32 messages the model just looked at: [direction 0=request 1=response, function code, exception flag]
        self.conv_view[f"{client}>{server}"] = {**rec, "seq": [[a["direction"], a["fc"], a["is_exception"]] for a in adus]}
        if p_attack < self.threshold:
            return
        cls_idx = int(np.argmax(probs[1:]) + 1)
        now = time.time()
        lat_ms = (now - adus[-1]["ts"]) * 1000.0
        self.stats["lat_ms"].append(lat_ms)
        alert = {
            "ts": now,
            "src": client,
            "dst": server,
            "cls": self.det.classes[cls_idx],
            "p": round(p_attack, 4),
            "probs": {c: round(float(v), 4) for c, v in zip(self.det.classes, probs)},
            "first_pkt_ts": adus[0]["ts"],
            "last_pkt_ts": adus[-1]["ts"],
            "latency_ms": round(lat_ms, 2),
        }
        tier = self.mit.handle_alert(alert)
        alert["tier"] = tier
        append_jsonl(self.paths["alerts"], alert)
        self.stats["alerts"] += 1
        log.info("ALERT %s->%s %s p=%.3f tier=%s lat=%.1fms", client, server, alert["cls"], p_attack, tier, lat_ms)

    def _sync_releases(self) -> None:
        """Pick up manual releases (dashboard / scripts/release.py) so hosts can be re-escalated."""
        rows = read_jsonl(self.paths["mitigations"])
        for r in rows[self._release_seen :]:
            if r.get("action") == "RELEASE" and r.get("ts", 0) > self.started:
                self.mit.engine.reset(r["ip"])
        self._release_seen = len(rows)

    def _write_stats(self) -> None:
        lat = self.stats["lat_ms"][-500:]
        atomic_write_json(
            self.paths["sensor_stats"],
            {
                "ts": time.time(),
                "mode": self.mit.mode,
                "packets": self.stats["packets"],
                "adus": self.stats["adus"],
                "windows": self.stats["windows"],
                "alerts": self.stats["alerts"],
                "dropped": self.stats["dropped"],
                "queue": self.q.qsize(),
                "lat_ms_mean": float(np.mean(lat)) if lat else None,
                "lat_ms_p95": float(np.percentile(lat, 95)) if lat else None,
                "feed": list(self.feed)[-25:],
                "conv_view": self.conv_view,
                "isolated": [ip for ip in {k.split(">")[0] for k in self.conv_view} if self.mit.tier_of(ip) >= TIER3],
            },
        )

    def run(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        sniffer = AsyncSniffer(iface=self.iface, filter=f"tcp port {self.plc_port}", prn=self._on_packet, store=False)
        sniffer.start()
        log.info("Sniffing %s (mode=%s, threshold=%.2f)", self.iface, self.mit.mode, self.threshold)
        last_aux = 0.0
        try:
            while True:
                try:
                    pkt = self.q.get(timeout=0.5)
                    self._process(pkt)
                except queue.Empty:
                    pass
                except Exception as exc:  # never crash on malformed packets
                    log.debug("packet error: %s", exc)
                if time.time() - last_aux > 0.5:
                    last_aux = time.time()
                    self._sync_releases()
                    self._write_stats()
        except KeyboardInterrupt:
            pass
        finally:
            sniffer.stop()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [SENSOR] %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None, help="mirror interface (default: from topology.json)")
    ap.add_argument("--mode", choices=["OTSHIELD", "BLOCK_HOST", "ALERT_ONLY"], default="OTSHIELD")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--models-dir", type=Path, default=REPO_ROOT / "models")
    ap.add_argument("--variant", default="hybrid")
    ap.add_argument("--dry-run", action="store_true", help="decide tiers but push no flows")
    args = ap.parse_args()
    iface = args.iface or (read_json(get_runtime_paths()["topology"]) or {}).get("mirror_iface")
    if not iface:
        raise SystemExit("No --iface and no topology.json; start the testbed first.")
    Sensor(iface, Detector(args.models_dir, args.variant), args.mode, args.threshold, args.dry_run).run()


if __name__ == "__main__":
    main()
