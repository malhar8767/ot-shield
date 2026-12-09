"""Live training figure: validation confusion matrix + loss + macro-F1, redrawn every epoch.

Writes reports/training/live_<variant>.png (overwritten each epoch - keep it open in the IDE,
it refreshes) and an epoch snapshot cm_<variant>_epNN.png.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

# Sequential single-hue ramp (blue, light -> dark) from the reference palette
BLUES = LinearSegmentedColormap.from_list(
    "seq_blue", ["#f4f9ff", "#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"]
)
SURFACE, INK, INK2, GRID, LINE = "#ffffff", "#191919", "#666666", "#e6e6e6", "#257de0"
ORANGE, AQUA = "#f47230", "#00b894"  # categorical slots 2 and 3
VARIANT_NAMES = {"hybrid": "Hybrid CNN + Transformer", "cnn_only": "CNN-only", "transformer_only": "Transformer-only"}


def _style(ax) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def plot_training_state(
    variant: str,
    cm: np.ndarray,
    classes: list[str],
    history: list[dict],
    out_dir: Path,
    split_name: str = "validation",
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    ep = history[-1]["epoch"]
    fig = plt.figure(figsize=(13, 5.2), facecolor=SURFACE)
    gs = fig.add_gridspec(2, 2, width_ratios=[1.25, 1], hspace=0.55, wspace=0.28)

    # --- confusion matrix: colour = row-normalised recall, text = count + % ---
    ax = fig.add_subplot(gs[:, 0])
    row = cm.sum(axis=1, keepdims=True)
    norm = np.divide(cm, row, out=np.zeros_like(cm, dtype=float), where=row > 0)
    ax.imshow(norm, cmap=BLUES, vmin=0, vmax=1)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            if row[i, 0] == 0:
                txt, color = "-", INK2
            else:
                txt = f"{cm[i, j]}\n{norm[i, j]:.0%}"
                color = "#ffffff" if norm[i, j] > 0.55 else INK
            ax.text(j, i, txt, ha="center", va="center", fontsize=9, color=color)
    short = [c.replace("unauthorized_", "unauth_") for c in classes]
    ax.set_xticks(range(len(classes)), short, rotation=20, ha="right")
    ax.set_yticks(range(len(classes)), short)
    ax.set_xlabel("Predicted", color=INK2)
    ax.set_ylabel("True", color=INK2)
    ax.tick_params(colors=INK, labelsize=9, length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks(np.arange(-0.5, len(classes)), minor=True)
    ax.set_yticks(np.arange(-0.5, len(classes)), minor=True)
    ax.grid(which="minor", color=SURFACE, linewidth=2)  # 2px surface gap between cells
    ax.tick_params(which="minor", length=0)
    ax.set_title(f"{split_name.capitalize()} confusion matrix - epoch {ep}", color=INK, fontsize=11, loc="left")

    epochs = [h["epoch"] for h in history]

    def _series(ax, key, label, color, offset):
        ys = [h.get(key) for h in history]
        if any(y is None for y in ys):
            return
        ax.plot(epochs, ys, color=color, linewidth=2, marker="o", markersize=5, label=f"{label} ({ys[-1]:.4f})")

    # --- error: train vs validation loss (one axis, same unit) ---
    ax1 = fig.add_subplot(gs[0, 1])
    _style(ax1)
    _series(ax1, "loss", "train", LINE, 6)
    _series(ax1, "val_loss", "val", ORANGE, -6)
    ax1.set_title("Error - cross-entropy loss (lower is better)", color=INK, fontsize=10, loc="left")
    ax1.set_xlim(0.5, max(epochs) + 0.5)
    ax1.set_xticks(epochs)
    ax1.legend(frameon=False, fontsize=8.5, loc="upper right", labelcolor=INK)

    # --- accuracy + macro-F1 (all on 0-1 scale) ---
    ax2 = fig.add_subplot(gs[1, 1])
    _style(ax2)
    _series(ax2, "train_acc", "train acc", LINE, 7)
    _series(ax2, "val_acc", "val acc", ORANGE, 0)
    _series(ax2, "val_f1", "val macro-F1", AQUA, -7)
    vals = [h.get(k) for h in history for k in ("train_acc", "val_acc", "val_f1") if h.get(k) is not None]
    ax2.set_ylim(max(0.0, min(vals) - 0.05), 1.02)
    ax2.set_xlim(0.5, max(epochs) + 0.5)
    ax2.set_xticks(epochs)
    ax2.set_xlabel("Epoch", color=INK2)
    ax2.set_title("Accuracy and macro-F1 (higher is better)", color=INK, fontsize=10, loc="left")
    ax2.legend(frameon=False, fontsize=8.5, loc="lower right", labelcolor=INK, title="latest epoch in ( )", title_fontsize=8)

    fig.suptitle(f"OT-Shield training - {VARIANT_NAMES.get(variant, variant)}", color=INK, fontsize=13,
                 x=0.02, ha="left", y=0.99)
    live = out_dir / f"live_{variant}.png"
    fig.savefig(live, dpi=130, facecolor=SURFACE, bbox_inches="tight")
    fig.savefig(out_dir / f"cm_{variant}_ep{ep:02d}.png", dpi=110, facecolor=SURFACE, bbox_inches="tight")
    plt.close(fig)
    return live


def text_confusion(cm: np.ndarray, classes: list[str]) -> str:
    w = max(len(c) for c in classes) + 2
    head = " " * w + "".join(f"{c[:10]:>12}" for c in classes)
    rows = [f"{c:<{w}}" + "".join(f"{v:>12d}" for v in r) for c, r in zip(classes, cm)]
    return "\n".join([head, *rows])
