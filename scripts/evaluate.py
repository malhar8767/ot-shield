"""Evaluate RF, CNN-only, Transformer-only, and Hybrid models -> reports/results.md + plots."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import torch
from sklearn.metrics import ConfusionMatrixDisplay, confusion_matrix, f1_score

from otshield.config import CLASSES, REPO_ROOT
from otshield.model.hybrid import OTShieldModel
from otshield.model.train import encode_fcs


def _plot_confusion(cm: np.ndarray, classes: list[str], title: str, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=classes)
    disp.plot(ax=ax, cmap="Blues", colorbar=False, xticks_rotation=25)
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def _plot_cls_attention(
    model: OTShieldModel,
    test_npz: dict[str, np.ndarray],
    meta: dict,
    out_path: Path,
) -> None:
    classes = meta["classes"]
    write_id = classes.index("unauthorized_write") if "unauthorized_write" in classes else 2
    idxs = np.where(test_npz["y"] == write_id)[0]
    if len(idxs) == 0:
        idxs = np.array([0])
    i = int(idxs[0])

    mean = np.array(meta["num_mean"], dtype=np.float32)
    std = np.array(meta["num_std"], dtype=np.float32)
    xb = torch.from_numpy(test_npz["X_bytes"][i : i + 1].astype(np.int64))
    xn = torch.from_numpy(((test_npz["X_num"][i : i + 1].astype(np.float32)) - mean) / std)
    xf = torch.from_numpy(encode_fcs(test_npz["X_fc"][i : i + 1], meta["fc_vocab"]))

    model.eval()
    with torch.no_grad():
        _, cls_attn = model(xb, xn, xf, return_attn=True)
    if cls_attn is None:
        return
    weights = cls_attn[0].cpu().numpy()
    fcs = test_npz["X_fc"][i].tolist()
    labels = [f"FC{fc}" for fc in fcs]

    fig, ax = plt.subplots(figsize=(11, 3.6))
    ax.bar(range(len(weights)), weights, color="#f97316")
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=60, ha="right", fontsize=8)
    ax.set_ylabel("[CLS] Attention Weight")
    ax.set_xlabel("Packet Position in 32-ADU Window (Function Code)")
    ax.set_title("Hybrid Model [CLS] Attention on an Unauthorized Write Window")
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def _measure_neural_latency_ms(
    model: OTShieldModel,
    xb: torch.Tensor,
    xn: torch.Tensor,
    xf: torch.Tensor,
    runs: int = 500,
) -> float:
    model.eval()
    with torch.no_grad():
        for _ in range(20):
            model(xb, xn, xf)
        t0 = time.perf_counter()
        for _ in range(runs):
            model(xb, xn, xf)
        elapsed = time.perf_counter() - t0
    return (elapsed / runs) * 1000.0


def evaluate_all(data_dir: Path, models_dir: Path, reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    test_npz = dict(np.load(data_dir / "test.npz"))
    y_true = test_npz["y"]

    with open(models_dir / "meta.json", "r", encoding="utf-8") as f:
        meta = json.load(f)
    classes = meta["classes"]
    label_ids = list(range(len(classes)))

    rows: list[dict] = []

    # 1. RandomForest baseline
    rf_path = models_dir / "rf.joblib"
    if rf_path.exists():
        rf = joblib.load(rf_path)
        rf.n_jobs = 1  # single-window latency: avoid thread-pool start-up cost per call
        y_pred = rf.predict(test_npz["X_stats"])
        sample = test_npz["X_stats"][:1]
        t0 = time.perf_counter()
        for _ in range(500):
            rf.predict(sample)
        lat_ms = ((time.perf_counter() - t0) / 500.0) * 1000.0
        per_cls = f1_score(y_true, y_pred, labels=label_ids, average=None, zero_division=0)
        macro = float(f1_score(y_true, y_pred, labels=label_ids, average="macro", zero_division=0))
        rows.append({"model": "RandomForest", "macro_f1": macro, "per_cls": per_cls, "lat_ms": lat_ms})
        _plot_confusion(confusion_matrix(y_true, y_pred, labels=label_ids), classes, "RandomForest", reports_dir / "cm_rf.png")

    # 2. Neural variants on CPU
    mean = np.array(meta["num_mean"], dtype=np.float32)
    std = np.array(meta["num_std"], dtype=np.float32)
    xb_all = torch.from_numpy(test_npz["X_bytes"].astype(np.int64))
    xn_all = torch.from_numpy(((test_npz["X_num"].astype(np.float32)) - mean) / std)
    xf_all = torch.from_numpy(encode_fcs(test_npz["X_fc"], meta["fc_vocab"]))

    pretty_names = {
        "cnn_only": "CNN-only",
        "transformer_only": "Transformer-only",
        "hybrid": "Hybrid (CNN+Transformer)",
    }

    for variant in ("cnn_only", "transformer_only", "hybrid"):
        ckpt_path = models_dir / f"{variant}.pt"
        if not ckpt_path.exists():
            continue
        ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=False)
        model = OTShieldModel(**ckpt["model_kwargs"])
        model.load_state_dict(ckpt["state_dict"])
        model.eval()

        preds: list[int] = []
        with torch.no_grad():
            for i in range(0, len(y_true), 128):
                logits = model(xb_all[i : i + 128], xn_all[i : i + 128], xf_all[i : i + 128])
                preds.extend(logits.argmax(dim=-1).tolist())
        y_pred = np.array(preds, dtype=np.int64)

        lat_ms = _measure_neural_latency_ms(model, xb_all[:1], xn_all[:1], xf_all[:1], runs=500)
        per_cls = f1_score(y_true, y_pred, labels=label_ids, average=None, zero_division=0)
        macro = float(f1_score(y_true, y_pred, labels=label_ids, average="macro", zero_division=0))
        rows.append({"model": pretty_names[variant], "macro_f1": macro, "per_cls": per_cls, "lat_ms": lat_ms})
        _plot_confusion(
            confusion_matrix(y_true, y_pred, labels=label_ids),
            classes,
            pretty_names[variant],
            reports_dir / f"cm_{variant}.png",
        )
        if variant == "hybrid":
            _plot_cls_attention(model, test_npz, meta, reports_dir / "cls_attention.png")

    lines = [
        "# OT-Shield Model Evaluation (Held-out Test Capture)",
        "",
        "| Model | Macro-F1 | " + " | ".join(classes) + " | CPU Latency (ms/win) |",
        "|---|---:|" + "|".join(["---:"] * len(classes)) + "|---:|",
    ]
    for r in rows:
        cls_cells = " | ".join(f"{v:.4f}" for v in r["per_cls"])
        lines.append(f"| {r['model']} | {r['macro_f1']:.4f} | {cls_cells} | {r['lat_ms']:.3f} |")

    md_path = reports_dir / "results.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved -> {md_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate all OT-Shield models on held-out test split")
    parser.add_argument("--data-dir", type=Path, default=REPO_ROOT / "data" / "processed")
    parser.add_argument("--models-dir", type=Path, default=REPO_ROOT / "models")
    parser.add_argument("--reports-dir", type=Path, default=REPO_ROOT / "reports")
    args = parser.parse_args()
    evaluate_all(args.data_dir, args.models_dir, args.reports_dir)


if __name__ == "__main__":
    main()
