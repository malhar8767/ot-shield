"""Download the Coimbra ICS_PCAPS release zip and extract a subset of modbusQueryFlooding captures.

Source: https://github.com/tjcruz-dei/ICS_PCAPS (release MODBUSTCP#1, captures2.zip, ~195 MB).
Each capture holds legitimate polling plus a Modbus query flood from 172.27.224.80; labels are
assigned per conversation in otshield/data/label.py (label_coimbra_adus).

    python scripts/download_coimbra.py [--all]
"""

from __future__ import annotations

import argparse
import shutil
import urllib.request
import zipfile
from pathlib import Path

from otshield.config import REPO_ROOT

URL = "https://github.com/tjcruz-dei/ICS_PCAPS/releases/download/MODBUSTCP%231/captures2.zip"
# Smaller captures keep the class balance sane and CPU training fast.
DEFAULT_FILES = ("1m-0,5h", "1m-1h", "5m-0,5h", "5m-1h")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "data" / "raw" / "coimbra")
    ap.add_argument("--zip", type=Path, default=REPO_ROOT / "data" / "raw" / "_downloads" / "captures2.zip")
    ap.add_argument("--all", action="store_true", help="extract all 11 modbusQueryFlooding captures")
    args = ap.parse_args()

    args.zip.parent.mkdir(parents=True, exist_ok=True)
    if not args.zip.exists() or args.zip.stat().st_size < 190_000_000:
        print(f"Downloading {URL} ...")
        with urllib.request.urlopen(URL) as r, open(args.zip, "wb") as fh:
            shutil.copyfileobj(r, fh)
    dest = args.out_dir / "modbusQueryFlooding"
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.zip) as z:
        for info in z.infolist():
            name = Path(info.filename).name
            if "modbusQueryFlooding/" not in info.filename or not name.endswith(".pcap"):
                continue
            if not args.all and not any(f"Flooding{tag}_" in name for tag in DEFAULT_FILES):
                continue
            with z.open(info) as src, open(dest / name, "wb") as dst:
                shutil.copyfileobj(src, dst)
            print(f"  extracted {name} ({info.file_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
