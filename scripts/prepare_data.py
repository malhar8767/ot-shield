"""Parse raw PCAPs, label them, build sliding windows, and split BY CAPTURE FILE."""

from __future__ import annotations

import argparse
import random
from collections import Counter
from pathlib import Path

import numpy as np

from otshield.config import CLASSES, REPO_ROOT, get_runtime_paths, load_config
from otshield.data.label import label_coimbra_adus, label_for_coimbra_path, label_testbed_adus, load_attack_log
from otshield.data.parse import read_pcap_adus
from otshield.data.windows import build_windows


def _concat_datasets(parts: list[dict[str, np.ndarray]]) -> dict[str, np.ndarray]:
    non_empty = [p for p in parts if len(p["y"]) > 0]
    if not non_empty:
        return {
            "X_bytes": np.zeros((0, 32, 64), dtype=np.uint8),
            "X_num": np.zeros((0, 32, 8), dtype=np.float32),
            "X_fc": np.zeros((0, 32), dtype=np.int32),
            "X_stats": np.zeros((0, 51), dtype=np.float32),
            "y": np.zeros((0,), dtype=np.int64),
        }
    return {k: np.concatenate([p[k] for p in non_empty], axis=0) for k in non_empty[0]}


def _cap_class(ds: dict[str, np.ndarray], cls_id: int, cap: int, rng: random.Random) -> dict[str, np.ndarray]:
    """Randomly subsample windows of one class to at most `cap` per file (flood is ~100x the others)."""
    idx = np.where(ds["y"] == cls_id)[0]
    if cap <= 0 or len(idx) <= cap:
        return ds
    drop = set(rng.sample(list(idx), len(idx) - cap))
    keep = np.array([i for i in range(len(ds["y"])) if i not in drop], dtype=np.int64)
    return {k: v[keep] for k, v in ds.items()}


def _print_split_counts(name: str, y: np.ndarray, files: list[Path]) -> None:
    counts = Counter(y.tolist())
    summary = ", ".join(f"{cls}={counts.get(i, 0)}" for i, cls in enumerate(CLASSES))
    file_names = [f.name for f in files]
    print(f"[{name:5s}] total={len(y):6d} ({summary}) | files={file_names}")


def prepare_all(
    testbed_dir: Path,
    coimbra_dir: Path,
    out_dir: Path,
    attack_log_path: Path,
    seed: int = 42,
    max_flood_per_file: int = 1500,
) -> None:
    cfg = load_config()
    dcfg = cfg["data"]
    plc_port = cfg["network"]["plc_port"]
    attack_entries = load_attack_log(attack_log_path)

    testbed_files = sorted(
        list(testbed_dir.glob("*.pcap")) + list(testbed_dir.glob("*.pcapng"))
    )
    if not testbed_files:
        raise FileNotFoundError(f"No PCAP files found in {testbed_dir}")

    # Testbed split: run3 -> test; run1 + run2 -> train/val pool
    test_files = [f for f in testbed_files if "run3" in f.stem.lower()]
    if not test_files and len(testbed_files) >= 2:
        test_files = [testbed_files[-1]]
    pool_testbed = [f for f in testbed_files if f not in test_files]

    coimbra_files: list[Path] = []
    if coimbra_dir.exists():
        for p in sorted(list(coimbra_dir.rglob("*.pcap")) + list(coimbra_dir.rglob("*.pcapng"))):
            if label_for_coimbra_path(p) is not None:
                coimbra_files.append(p)

    # Split BY FILE: run3 -> test, run4 (+ one Coimbra capture) -> val, everything else -> train.
    # Val needs a testbed run so recon / unauthorized_write are present for early stopping.
    rng = random.Random(seed)
    val_files = [f for f in pool_testbed if "run4" in f.stem.lower()]
    if coimbra_files:
        val_files.append(rng.choice(coimbra_files))
    train_files = [f for f in pool_testbed + coimbra_files if f not in val_files]

    def process_files(files: list[Path]) -> dict[str, np.ndarray]:
        datasets = []
        for f in files:
            adus = read_pcap_adus(f, plc_port=plc_port)
            if not adus:
                print(f"  [warn] {f.name}: 0 Modbus ADUs")
                continue
            if f in testbed_files:
                labels = label_testbed_adus(adus, attack_entries)
            else:
                labels = label_coimbra_adus(adus, f)
            ds = build_windows(
                adus,
                labels,
                window_size=int(dcfg["window_size"]),
                stride=int(dcfg["stride"]),
                malicious_ratio=float(dcfg["malicious_window_ratio"]),
                plc_port=plc_port,
            )
            n_before = len(ds["y"])
            ds = _cap_class(ds, CLASSES.index("flood_dos"), max_flood_per_file, rng)
            print(f"  [file] {f.name}: {len(adus)} ADUs -> {n_before} windows ({len(ds['y'])} after flood cap)")
            datasets.append(ds)
        return _concat_datasets(datasets)

    print("=== Processing TRAIN files ===")
    train_ds = process_files(train_files)
    print("=== Processing VAL files ===")
    val_ds = process_files(val_files)
    print("=== Processing TEST files ===")
    test_ds = process_files(test_files)

    out_dir.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out_dir / "train.npz", **train_ds)
    np.savez_compressed(out_dir / "val.npz", **val_ds)
    np.savez_compressed(out_dir / "test.npz", **test_ds)

    print("\n=== Split Class Counts ===")
    _print_split_counts("train", train_ds["y"], train_files)
    _print_split_counts("val", val_ds["y"], val_files)
    _print_split_counts("test", test_ds["y"], test_files)


def main() -> None:
    paths = get_runtime_paths()
    parser = argparse.ArgumentParser(description="Prepare train/val/test window NPZ datasets")
    parser.add_argument("--testbed-dir", type=Path, default=REPO_ROOT / "data" / "raw" / "testbed")
    parser.add_argument("--coimbra-dir", type=Path, default=REPO_ROOT / "data" / "raw" / "coimbra")
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "data" / "processed")
    parser.add_argument("--attack-log", type=Path, default=REPO_ROOT / "data" / "raw" / "testbed" / "attack_log.jsonl")
    args = parser.parse_args()
    prepare_all(args.testbed_dir, args.coimbra_dir, args.out_dir, args.attack_log)


if __name__ == "__main__":
    main()
