"""Training pipeline for OT-Shield neural variants (hybrid, cnn_only, transformer_only)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import confusion_matrix, f1_score
from torch.utils.data import DataLoader, TensorDataset

from otshield.config import CLASSES, REPO_ROOT, load_config
from otshield.model.hybrid import OTShieldModel
from otshield.model.live_plot import plot_training_state, text_confusion


def encode_fcs(x_fc: np.ndarray, fc_vocab: dict[str, int]) -> np.ndarray:
    out = np.zeros_like(x_fc, dtype=np.int64)
    for k, v in fc_vocab.items():
        out[x_fc == int(k)] = v
    return out


def build_meta(train_npz: dict[str, np.ndarray], classes: list[str]) -> dict:
    unique_fcs = sorted(int(fc) for fc in np.unique(train_npz["X_fc"]))
    fc_vocab = {str(fc): idx + 1 for idx, fc in enumerate(unique_fcs)}  # 0 reserved for <UNK>

    x_num = train_npz["X_num"].astype(np.float32)
    num_mean = x_num.mean(axis=(0, 1)).tolist()
    num_std = np.maximum(x_num.std(axis=(0, 1)), 1e-5).tolist()

    return {
        "classes": classes,
        "fc_vocab": fc_vocab,
        "fc_vocab_size": len(fc_vocab) + 1,
        "num_mean": num_mean,
        "num_std": num_std,
        "window_size": int(train_npz["X_num"].shape[1]),
        "raw_bytes_len": int(train_npz["X_bytes"].shape[2]),
    }


def make_loader(npz_data: dict[str, np.ndarray], meta: dict, batch_size: int, shuffle: bool) -> DataLoader:
    x_bytes = torch.from_numpy(npz_data["X_bytes"].astype(np.int64))
    mean = np.array(meta["num_mean"], dtype=np.float32)
    std = np.array(meta["num_std"], dtype=np.float32)
    x_num_norm = (npz_data["X_num"].astype(np.float32) - mean) / std
    x_num = torch.from_numpy(x_num_norm)
    x_fc = torch.from_numpy(encode_fcs(npz_data["X_fc"], meta["fc_vocab"]))
    y = torch.from_numpy(npz_data["y"].astype(np.int64))
    ds = TensorDataset(x_bytes, x_num, x_fc, y)
    return DataLoader(ds, batch_size=batch_size, shuffle=shuffle)


def compute_class_weights(y: np.ndarray, num_classes: int) -> torch.Tensor:
    counts = np.bincount(y, minlength=num_classes).astype(np.float32)
    counts = np.maximum(counts, 1.0)
    weights = counts.sum() / (num_classes * counts)
    weights = np.clip(weights, 0.25, 10.0)
    return torch.tensor(weights, dtype=torch.float32)


def eval_predictions(
    model: nn.Module, loader: DataLoader, device: torch.device, criterion: nn.Module | None = None
) -> tuple[list[int], list[int], float]:
    """Return (targets, preds, mean loss) over a loader."""
    model.eval()
    preds: list[int] = []
    targets: list[int] = []
    total, n = 0.0, 0
    with torch.no_grad():
        for xb, xn, xf, y in loader:
            logits = model(xb.to(device), xn.to(device), xf.to(device))
            if criterion is not None:
                total += float(criterion(logits, y.to(device)).item()) * len(y)
                n += len(y)
            preds.extend(logits.argmax(dim=-1).cpu().tolist())
            targets.extend(y.tolist())
    return targets, preds, total / max(1, n)


def eval_macro_f1(model: nn.Module, loader: DataLoader, device: torch.device) -> float:
    targets, preds, _ = eval_predictions(model, loader, device)
    return float(f1_score(targets, preds, average="macro", zero_division=0))


def train_variant(
    variant: str,
    train_npz: dict[str, np.ndarray],
    val_npz: dict[str, np.ndarray],
    meta: dict,
    models_dir: Path,
    epochs: int = 15,
    batch_size: int = 64,
    lr: float = 3e-4,
    patience: int = 4,
) -> Path:
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    cfg = load_config()["model"]

    train_loader = make_loader(train_npz, meta, batch_size=batch_size, shuffle=True)
    val_loader = make_loader(val_npz, meta, batch_size=batch_size, shuffle=False) if len(val_npz["y"]) > 0 else None

    model = OTShieldModel(
        variant=variant,
        fc_vocab_size=meta["fc_vocab_size"],
        num_features=len(meta["num_mean"]),
        window_size=meta["window_size"],
        d_model=int(cfg["d_model"]),
        n_heads=int(cfg["n_heads"]),
        n_layers=int(cfg["n_layers"]),
        ff_dim=int(cfg["ff_dim"]),
        dropout=float(cfg["dropout"]),
        num_classes=len(meta["classes"]),
    ).to(device)

    class_weights = compute_class_weights(train_npz["y"], len(meta["classes"])).to(device)
    criterion = nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)

    best_f1 = -1.0
    best_state = None
    no_improve = 0
    history: list[dict] = []
    plot_dir = REPO_ROOT / "reports" / "training"
    labels = list(range(len(meta["classes"])))

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        n_batches = 0
        n_correct = n_seen = 0
        for xb, xn, xf, y in train_loader:
            optimizer.zero_grad()
            logits = model(xb.to(device), xn.to(device), xf.to(device))
            loss = criterion(logits, y.to(device))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.item())
            n_batches += 1
            n_correct += int((logits.argmax(dim=-1).cpu() == y).sum())
            n_seen += len(y)

        targets, preds, val_loss = eval_predictions(
            model, val_loader if val_loader is not None else train_loader, device, criterion
        )
        present = sorted(set(targets))  # macro-F1 over the classes present in the validation files
        val_f1 = float(f1_score(targets, preds, labels=present, average="macro", zero_division=0))
        val_acc = float(np.mean(np.array(targets) == np.array(preds)))
        cm = confusion_matrix(targets, preds, labels=labels)
        history.append({
            "epoch": epoch,
            "loss": total_loss / max(1, n_batches),
            "val_loss": val_loss,
            "train_acc": n_correct / max(1, n_seen),
            "val_acc": val_acc,
            "val_f1": val_f1,
        })
        h = history[-1]
        print(
            f"[{variant}] epoch={epoch:02d}/{epochs} | train loss={h['loss']:.4f} acc={h['train_acc']:.4f} "
            f"| val loss={val_loss:.4f} acc={val_acc:.4f} macro_f1={val_f1:.4f} "
            f"| val errors={int(cm.sum() - np.trace(cm))}/{int(cm.sum())}"
        )
        print(text_confusion(cm, meta["classes"]), flush=True)
        live = plot_training_state(variant, cm, meta["classes"], history, plot_dir)
        print(f"[{variant}] live plot -> {live}", flush=True)

        if val_f1 > best_f1:
            best_f1 = val_f1
            best_state = {k: v.cpu() for k, v in model.state_dict().items()}
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                print(f"[{variant}] Early stopping at epoch {epoch} (best val_macro_f1={best_f1:.4f})")
                break

    models_dir.mkdir(parents=True, exist_ok=True)
    plot_dir.mkdir(parents=True, exist_ok=True)
    with open(plot_dir / f"history_{variant}.json", "w", encoding="utf-8") as fh:
        json.dump(history, fh, indent=1)
    out_path = models_dir / f"{variant}.pt"
    torch.save(
        {
            "variant": variant,
            "state_dict": best_state if best_state is not None else model.state_dict(),
            "best_val_macro_f1": best_f1,
            "model_kwargs": {
                "variant": variant,
                "fc_vocab_size": meta["fc_vocab_size"],
                "num_features": len(meta["num_mean"]),
                "window_size": meta["window_size"],
                "d_model": int(cfg["d_model"]),
                "n_heads": int(cfg["n_heads"]),
                "n_layers": int(cfg["n_layers"]),
                "ff_dim": int(cfg["ff_dim"]),
                "dropout": float(cfg["dropout"]),
                "num_classes": len(meta["classes"]),
            },
        },
        out_path,
    )
    print(f"[{variant}] Saved checkpoint -> {out_path}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Train OT-Shield neural model(s)")
    parser.add_argument("--variant", choices=["hybrid", "cnn_only", "transformer_only", "all"], default="all")
    parser.add_argument("--data-dir", type=Path, default=REPO_ROOT / "data" / "processed")
    parser.add_argument("--models-dir", type=Path, default=REPO_ROOT / "models")
    parser.add_argument("--epochs", type=int, default=15)
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--lr", type=float, default=3e-4)
    args = parser.parse_args()

    train_npz = dict(np.load(args.data_dir / "train.npz"))
    val_npz = dict(np.load(args.data_dir / "val.npz"))
    meta = build_meta(train_npz, CLASSES)

    args.models_dir.mkdir(parents=True, exist_ok=True)
    with open(args.models_dir / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    variants = ["hybrid", "cnn_only", "transformer_only"] if args.variant == "all" else [args.variant]
    for v in variants:
        train_variant(v, train_npz, val_npz, meta, args.models_dir, args.epochs, args.batch_size, args.lr)


if __name__ == "__main__":
    main()
