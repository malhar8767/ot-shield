"""RandomForest baseline trained on leak-free window statistics."""

from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

from otshield.config import REPO_ROOT


def train_rf(data_dir: Path, models_dir: Path, n_estimators: int = 200) -> Path:
    train_npz = np.load(data_dir / "train.npz")
    val_npz = np.load(data_dir / "val.npz")

    x_train, y_train = train_npz["X_stats"], train_npz["y"]
    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(x_train, y_train)

    if len(val_npz["y"]) > 0:
        val_pred = clf.predict(val_npz["X_stats"])
        val_f1 = f1_score(val_npz["y"], val_pred, average="macro", zero_division=0)
        print(f"[rf] val_macro_f1={val_f1:.4f}")

    models_dir.mkdir(parents=True, exist_ok=True)
    out_path = models_dir / "rf.joblib"
    joblib.dump(clf, out_path)
    print(f"[rf] Saved model -> {out_path}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Train RandomForest baseline")
    parser.add_argument("--data-dir", type=Path, default=REPO_ROOT / "data" / "processed")
    parser.add_argument("--models-dir", type=Path, default=REPO_ROOT / "models")
    parser.add_argument("--n-estimators", type=int, default=200)
    args = parser.parse_args()
    train_rf(args.data_dir, args.models_dir, args.n_estimators)


if __name__ == "__main__":
    main()
