"""Modbus-aware scrubber proxy (TIER2). Runs on the scrubber host, listens on :502.

Suspect hosts are steered here by OpenFlow (dst rewritten to the scrubber). For each client
connection we look up the real PLC in scrubber_map.json and connect upstream.
  fc 1-4 (reads)                   -> forwarded, response relayed
  fc 5/6/15/16/22/23 or unknown    -> exception (fc|0x80, code 0x01 ILLEGAL FUNCTION), same tx id
Handles partial frames and multiple ADUs per TCP segment.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import struct
import time

from otshield.config import append_jsonl, get_runtime_paths, read_json

READ_FCS = {1, 2, 3, 4}
log = logging.getLogger("scrubber")


def exception_frame(header: bytes, fc: int, code: int = 0x01) -> bytes:
    tx_id, _proto, _len, unit = struct.unpack(">HHHB", header)
    return struct.pack(">HHHBBB", tx_id, 0, 3, unit, (fc | 0x80) & 0xFF, code)


def split_frames(buf: bytearray) -> list[bytes]:
    """Pop all complete MBAP frames from buf (in place). Raises ValueError on a bad header."""
    frames = []
    while len(buf) >= 7:
        _tx, proto, length, _unit = struct.unpack_from(">HHHB", buf, 0)
        if proto != 0 or length < 2 or length > 254:
            raise ValueError("invalid MBAP header")
        total = 6 + length
        if len(buf) < total:
            break
        frames.append(bytes(buf[:total]))
        del buf[:total]
    return frames


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(7)
    length = struct.unpack(">H", header[4:6])[0]
    return header + await reader.readexactly(length - 1)


class Scrubber:
    def __init__(self, default_plc: str, upstream_port: int, map_path=None, log_path=None):
        paths = get_runtime_paths()
        self.default_plc = default_plc
        self.upstream_port = upstream_port
        self.map_path = map_path or paths["scrubber_map"]
        self.log_path = log_path or paths["scrubber_log"]

    def _plc_for(self, client_ip: str) -> str:
        smap = read_json(self.map_path, {}) or {}
        return smap.get(client_ip, self.default_plc)

    def _log(self, client_ip: str, fc: int, verdict: str, frame: bytes) -> None:
        addr = struct.unpack(">H", frame[8:10])[0] if len(frame) >= 10 else None
        append_jsonl(
            self.log_path,
            {"ts": time.time(), "client": client_ip, "fc": fc, "verdict": verdict, "addr": addr},
        )

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_ip = writer.get_extra_info("peername")[0]
        plc_ip = self._plc_for(client_ip)
        up_r = up_w = None
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(plc_ip, self.upstream_port), 3.0)
        except (OSError, asyncio.TimeoutError) as exc:
            log.warning("upstream %s unreachable: %s", plc_ip, exc)
        log.info("client %s -> upstream %s:%d", client_ip, plc_ip, self.upstream_port)
        buf = bytearray()
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                buf.extend(data)
                try:
                    frames = split_frames(buf)
                except ValueError:
                    log.warning("malformed MBAP from %s, closing", client_ip)
                    break
                for frame in frames:
                    fc = frame[7]
                    if fc in READ_FCS and up_w is not None:
                        up_w.write(frame)
                        await up_w.drain()
                        resp = await asyncio.wait_for(_read_frame(up_r), 3.0)
                        writer.write(resp)
                        self._log(client_ip, fc, "forwarded", frame)
                    else:
                        writer.write(exception_frame(frame[:7], fc, 0x01))
                        self._log(client_ip, fc, "blocked", frame)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError) as exc:
            log.info("connection %s ended: %s", client_ip, exc)
        finally:
            for w in (writer, up_w):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass


async def serve(host: str, port: int, default_plc: str, upstream_port: int) -> None:
    scrub = Scrubber(default_plc, upstream_port)
    server = await asyncio.start_server(scrub.handle, host, port)
    log.info("Scrubber listening on %s:%d (default PLC %s:%d)", host, port, default_plc, upstream_port)
    async with server:
        await server.serve_forever()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [SCRUB] %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("--plc", default="10.0.0.20")
    ap.add_argument("--upstream-port", type=int, default=502)
    args = ap.parse_args()
    asyncio.run(serve(args.host, args.port, args.plc, args.upstream_port))


if __name__ == "__main__":
    main()
