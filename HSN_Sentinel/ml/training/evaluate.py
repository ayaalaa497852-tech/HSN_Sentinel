"""
ml/training/evaluate.py  --  Evaluation metrics, confusion matrices and report for the Sentinel detector.

OWNER: Person 5 (ML Model Developer).

Used by train.py, and also runnable on its own against any labelled CSV:

    python -m ml.training.evaluate --input data/processed/cicids2017_clean.csv
    python -m ml.training.evaluate --input data/samples/cicids2017_sample.csv --output-dir reports/ml_eval

Metrics (cybersecurity first: missed attacks matter more than overall accuracy)
    * Binary, attack vs normal: recall (detection rate), precision, F1, F2, false-negative rate (missed
      attacks), false-positive rate (false alarms) and the 2x2 confusion matrix.
    * Multi-class, per AttackType: precision, recall, F1, support, macro and weighted averages, accuracy,
      and the full confusion matrix.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, fbeta_score, f1_score,
                             precision_recall_fscore_support, precision_score, recall_score)

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
def binary_metrics(y_true_attack: Sequence[int], y_pred_attack: Sequence[int]) -> Dict[str, Any]:
    """Attack (1) vs normal (0)."""
    yt = np.asarray(y_true_attack, dtype=int)
    yp = np.asarray(y_pred_attack, dtype=int)
    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    return {
        "accuracy": round(float(accuracy_score(yt, yp)), 4),
        "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
        "f1": round(float(f1_score(yt, yp, zero_division=0)), 4),
        "f2": round(float(fbeta_score(yt, yp, beta=2, zero_division=0)), 4),
        "false_negative_rate": round(fn / (fn + tp), 4) if (fn + tp) else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "confusion_matrix": {"labels": ["normal", "attack"], "matrix": cm.tolist()},
    }


def multiclass_metrics(y_true: Sequence[str], y_pred: Sequence[str],
                       labels: Optional[List[str]] = None) -> Dict[str, Any]:
    yt = pd.Series(list(y_true), dtype=str)
    yp = pd.Series(list(y_pred), dtype=str)
    if labels is None:
        labels = sorted(set(yt) | set(yp), key=lambda c: (c != "normal", c))
    p, r, f, s = precision_recall_fscore_support(yt, yp, labels=labels, zero_division=0)
    per_class = {lab: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4),
                       "f1": round(float(f[i]), 4), "support": int(s[i])} for i, lab in enumerate(labels)}
    present = [lab for lab in labels if per_class[lab]["support"] > 0]
    return {
        "accuracy": round(float(accuracy_score(yt, yp)), 4),
        "macro_precision": round(float(precision_score(yt, yp, labels=present, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(yt, yp, labels=present, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(yt, yp, labels=present, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(yt, yp, labels=present, average="weighted", zero_division=0)), 4),
        "per_class": per_class,
        "confusion_matrix": {"labels": labels, "matrix": confusion_matrix(yt, yp, labels=labels).tolist()},
    }


def evaluate_predictions(y_true: Sequence[str], y_pred: Sequence[str]) -> Dict[str, Any]:
    yt = [str(v) for v in y_true]
    yp = [str(v) for v in y_pred]
    return {
        "n_samples": len(yt),
        "binary": binary_metrics([int(v != "normal") for v in yt], [int(v != "normal") for v in yp]),
        "multiclass": multiclass_metrics(yt, yp),
    }


def evaluate_model(model: Any, df: pd.DataFrame, label_col: str = "attack_type") -> Dict[str, Any]:
    """Evaluate a loaded SentinelModel on a labelled frame (Sentinel or CICIDS columns + attack_type)."""
    preds = model.predict_frame(df)
    metrics = evaluate_predictions(df[label_col].astype(str).str.lower().tolist(), [p.attack_type for p in preds])
    metrics["attack_threshold"] = model.attack_threshold
    return metrics


# --------------------------------------------------------------------------- #
# Plots and report
# --------------------------------------------------------------------------- #
def plot_confusion_matrix(cm: Dict[str, Any], path: Path, title: str, normalize: bool = True) -> Optional[Path]:
    """Save a confusion-matrix PNG. Returns None if matplotlib is unavailable."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:  # pragma: no cover
        return None
    labels = cm["labels"]
    m = np.asarray(cm["matrix"], dtype=float)
    shown = m / np.where(m.sum(axis=1, keepdims=True) == 0, 1, m.sum(axis=1, keepdims=True)) if normalize else m
    size = max(4.5, 0.75 * len(labels) + 2)
    fig, ax = plt.subplots(figsize=(size, size * 0.85))
    im = ax.imshow(shown, cmap="Blues", vmin=0, vmax=1 if normalize else None)
    ax.set_xticks(range(len(labels)), labels, rotation=35, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    for i in range(len(labels)):
        for j in range(len(labels)):
            txt = f"{shown[i, j]:.2f}\n({int(m[i, j])})" if normalize else f"{int(m[i, j])}"
            ax.text(j, i, txt, ha="center", va="center", fontsize=8,
                    color="white" if shown[i, j] > 0.6 * (shown.max() or 1) else "black")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=130)
    plt.close(fig)
    return path


def _cm_markdown(cm: Dict[str, Any]) -> str:
    labels = cm["labels"]
    head = "| actual \\ predicted | " + " | ".join(labels) + " |\n|---|" + "---:|" * len(labels) + "\n"
    rows = "".join(f"| **{a}** | " + " | ".join(str(v) for v in row) + " |\n"
                   for a, row in zip(labels, cm["matrix"]))
    return head + rows


def metrics_markdown(metrics: Dict[str, Any]) -> str:
    b, m = metrics["binary"], metrics["multiclass"]
    lines = [
        "**Attack vs normal**\n",
        "| Recall (detection rate) | Precision | F1 | F2 | Missed attacks (FNR) | False alarms (FPR) | Accuracy |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {b['recall']} | {b['precision']} | {b['f1']} | {b['f2']} | {b['false_negative_rate']} "
        f"({b['fn']} flows) | {b['false_positive_rate']} ({b['fp']} flows) | {b['accuracy']} |\n",
        _cm_markdown(b["confusion_matrix"]),
        "\n**Per attack type**\n",
        f"Accuracy {m['accuracy']} · Macro precision {m['macro_precision']} · Macro recall {m['macro_recall']} · "
        f"Macro F1 {m['macro_f1']} · Weighted F1 {m['weighted_f1']}\n",
        "| Class | Precision | Recall | F1 | Support |", "|---|---:|---:|---:|---:|",
    ]
    lines += [f"| {c} | {v['precision']} | {v['recall']} | {v['f1']} | {v['support']} |"
              for c, v in m["per_class"].items()]
    lines += ["", _cm_markdown(m["confusion_matrix"])]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Optional[Sequence[str]] = None) -> int:
    from ml.sentinel_model import ModelError, SentinelModel
    from ml.training.train import load_dataset

    ap = argparse.ArgumentParser(description="Evaluate the Sentinel AI detector on a labelled CSV.")
    ap.add_argument("--input", type=Path, required=True, help="Labelled CSV file or folder (CICIDS or Sentinel columns)")
    ap.add_argument("--model", type=Path, default=None, help="Default: config model_path() (ml/models/detector.joblib)")
    ap.add_argument("--output-dir", type=Path, default=_ROOT / "reports" / "ml_eval")
    ap.add_argument("--max-per-class", type=int, default=None)
    args = ap.parse_args(argv)

    if args.model is None:
        from config import get_config
        args.model = get_config().model_path()
    try:
        model = SentinelModel.load(args.model)
    except ModelError as exc:
        print(f"[{exc.code}] {exc}", file=sys.stderr)
        return 2
    df, info = load_dataset(args.input, max_per_class=args.max_per_class)
    metrics = evaluate_model(model, df)
    metrics["dataset"] = info
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    (out / "eval_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    plot_confusion_matrix(metrics["multiclass"]["confusion_matrix"], out / "confusion_matrix.png",
                          "Sentinel detector - attack types (row-normalised)")
    plot_confusion_matrix(metrics["binary"]["confusion_matrix"], out / "confusion_matrix_binary.png",
                          "Sentinel detector - attack vs normal")
    (out / "eval_report.md").write_text(f"# Evaluation of {args.model.name}\n\nInput: `{args.input}`\n\n"
                                        + metrics_markdown(metrics) + "\n", encoding="utf-8")
    b = metrics["binary"]
    print(f"recall={b['recall']} precision={b['precision']} f1={b['f1']} "
          f"macro_f1={metrics['multiclass']['macro_f1']} -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
