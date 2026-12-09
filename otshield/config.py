"""Shared constants, paths, and configuration loader for OT-Shield."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

# abspath (not resolve) so a space-free symlink such as /opt/ot-shield is preserved for Mininet cmd() strings.
REPO_ROOT = Path(os.path.abspath(__file__)).parent.parent
CONFIG_FILE = REPO_ROOT / "configs" / "default.yaml"

RUNTIME_DIR = Path(os.environ.get("OTSHIELD_RUNTIME_DIR", "/tmp/otshield"))

CLASSES = ["benign", "recon", "unauthorized_write", "flood_dos"]
CLASS_TO_ID = {name: idx for idx, name in enumerate(CLASSES)}
CLASS_TO_IDX = CLASS_TO_ID  # backwards-compatible alias


def get_runtime_paths(runtime_dir: Path | None = None) -> dict[str, Path]:
    d = Path(runtime_dir) if runtime_dir is not None else RUNTIME_DIR
    return {
        "dir": d,
        "state": d / "state.json",
        "topology": d / "topology.json",
        "alerts": d / "alerts.jsonl",
        "mitigations": d / "mitigations.jsonl",
        "attack_log": d / "attack_log.jsonl",
        "scrubber_log": d / "scrubber_log.jsonl",
        "scrubber_map": d / "scrubber_map.json",
        "hmi_stats": d / "hmi_stats.json",
        "sensor_stats": d / "sensor_stats.json",
    }


def ensure_runtime_dir() -> Path:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    return RUNTIME_DIR


def atomic_write_json(path: Path, obj: Any) -> None:
    """Write JSON via temp file + rename so readers never see a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append a single JSON line to a runtime log file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def read_jsonl(path: Path, limit: int | None = None) -> list[dict[str, Any]]:
    """Read JSONL records, ignoring malformed or partially flushed lines."""
    path = Path(path)
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    if limit is not None and limit > 0:
        return rows[-limit:]
    return rows


_CFG_CACHE: dict[str, Any] | None = None


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load configs/default.yaml (cached)."""
    global _CFG_CACHE
    if path is None and _CFG_CACHE is not None:
        return _CFG_CACHE
    import yaml  # type: ignore

    with open(Path(path) if path else CONFIG_FILE, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if path is None:
        _CFG_CACHE = cfg
    return cfg
