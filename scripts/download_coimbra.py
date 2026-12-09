"""Download Coimbra ICS PCAPs (modbusQueryFlooding + clean/normal) from GitHub."""

from __future__ import annotations

import argparse
import tarfile
import zipfile
from pathlib import Path

import requests

from otshield.config import REPO_ROOT

GITHUB_API_CONTENTS = "https://api.github.com/repos/tjcruz-dei/ICS_PCAPS/contents"
GITHUB_API_RELEASES = "https://api.github.com/repos/tjcruz-dei/ICS_PCAPS/releases"
TARGET_FOLDERS = {
    "modbusQueryFlooding": "modbusQueryFlooding",
    "clean": "normal",
    "normal": "normal",
}


def _maybe_extract(archive_path: Path) -> None:
    lower = archive_path.name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(archive_path.parent)
    elif lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tf:
            tf.extractall(archive_path.parent)


def _download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        print(f"  [skip] {dest.name} already exists")
        return
    print(f"  [get]  {url} -> {dest}")
    with requests.get(url, stream=True, timeout=60) as r:
        r.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 64):
                if chunk:
                    f.write(chunk)
    _maybe_extract(dest)


def _walk_github_dir(url: str, out_root: Path, label_dir: str | None = None) -> int:
    count = 0
    r = requests.get(url, timeout=30)
    if r.status_code != 200:
        return 0
    for item in r.json():
        name = item.get("name", "")
        itype = item.get("type")
        if itype == "dir":
            next_label = label_dir
            for key, mapped in TARGET_FOLDERS.items():
                if key.lower() in name.lower():
                    next_label = mapped
                    break
            count += _walk_github_dir(item["url"], out_root, next_label)
        elif itype == "file" and name.lower().endswith((".pcap", ".pcapng")):
            file_label = label_dir
            if file_label is None:
                for key, mapped in TARGET_FOLDERS.items():
                    if key.lower() in name.lower():
                        file_label = mapped
                        break
            if file_label and item.get("download_url"):
                _download_file(item["download_url"], out_root / file_label / name)
                count += 1
    return count


def download_coimbra(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    downloaded = 0

    print("[Coimbra] Checking GitHub releases...")
    rel = requests.get(GITHUB_API_RELEASES, timeout=30)
    if rel.status_code == 200:
        for release in rel.json():
            for asset in release.get("assets", []):
                name = asset.get("name", "")
                lower = name.lower()
                if not lower.endswith((".pcap", ".pcapng", ".zip", ".tar.gz", ".tgz")):
                    continue
                if "flood" in lower:
                    _download_file(asset["browser_download_url"], out_dir / "modbusQueryFlooding" / name)
                    downloaded += 1
                elif "clean" in lower or "normal" in lower:
                    _download_file(asset["browser_download_url"], out_dir / "normal" / name)
                    downloaded += 1

    print("[Coimbra] Checking repository tree for Modbus PCAPs...")
    downloaded += _walk_github_dir(GITHUB_API_CONTENTS, out_dir)

    if downloaded == 0:
        print(
            "[Coimbra] No matching PCAPs auto-downloaded via GitHub API "
            "(check network or inspect https://github.com/tjcruz-dei/ICS_PCAPS)."
        )
    else:
        print(f"[Coimbra] Done: {downloaded} files under {out_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Download Coimbra ICS PCAPs")
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "data" / "raw" / "coimbra")
    args = parser.parse_args()
    download_coimbra(args.out_dir)


if __name__ == "__main__":
    main()
