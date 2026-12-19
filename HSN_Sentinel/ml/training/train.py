"""
ml/training/train.py  --  Train, compare and save the Sentinel AI detection model.

OWNER: Person 5 (ML Model Developer).

Inputs
    * Real data (for the final model): the CICIDS2017 `MachineLearningCSV` files (raw), or the cleaned CSV
      produced by Person 2 (`data/prepare_dataset.py --output ...`). A single CSV or a folder of CSVs.
    * Development only: `--dev-synthetic` builds a larger synthetic set with Person 2's generator.

Steps
    1. Load only the columns needed for the 9 contract features + label (keeps RAM low on 2.8M rows),
       map labels to AttackType (Person 2's mapping), optionally cap rows per raw label.
    2. Remove exact duplicates (features + label) on the WHOLE set before splitting, so the test set never
       contains copies of training rows (a known CICIDS2017 problem that inflates scores).
    3. Stratified train/test split (Person 4's `stratified_split`).
    4. Fit Person 4's PreprocessingPipeline on the TRAIN split only.
    5. Train and compare candidates:
         - rf_balanced    RandomForest, class_weight="balanced_subsample"  (handles class imbalance)
         - rf_unweighted  RandomForest, no class weights                   (baseline)
         - isolation_forest  unsupervised, trained on normal traffic only  (binary baseline + anomaly score)
       For each RandomForest the attack threshold on 1 - P(normal) is tuned on out-of-bag predictions to
       maximise F2 (recall weighted 2x over precision). Selection uses OOB scores, never the test set.
    6. Evaluate the chosen model on the held-out test set, save the bundle to cfg.model_path()
       (ml/models/detector.joblib), metrics JSON, confusion-matrix PNGs and ml/model_report.md.

Usage (from the project root)
    python -m ml.training.train --input data/raw/                      # real CICIDS2017 CSV folder
    python -m ml.training.train --input data/raw/ --max-per-class 50000 # cap big classes (faster, less RAM)
    python -m ml.training.train --dev-synthetic                        # demo model on synthetic data
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import joblib  # noqa: E402
import sklearn  # noqa: E402
from sklearn.ensemble import IsolationForest, RandomForestClassifier  # noqa: E402

from config import get_config  # noqa: E402
from ml.sentinel_model import BUNDLE_FORMAT, SentinelModel  # noqa: E402
from ml.training.evaluate import (binary_metrics, evaluate_model, metrics_markdown,  # noqa: E402
                                  plot_confusion_matrix)
from preprocessing import PreprocessingPipeline, project_to_sentinel_features, stratified_split  # noqa: E402
from preprocessing.feature_engineering import ATTACK_TYPES  # noqa: E402

LABEL_COL = "attack_type"
# CICIDS2017 source columns used to build the 9 contract features (see preprocessing.project_to_sentinel_features)
_SOURCE_COLUMNS = {"Flow Duration", "Total Length of Bwd Packets", "Total Length of Fwd Packets",
                   "Destination Port", "Source Port", "Protocol", "Label", "raw_label", LABEL_COL}


# --------------------------------------------------------------------------- #
# Data loading
# --------------------------------------------------------------------------- #
def _prepare_module():
    """Import Person 2's data/prepare_dataset.py (data/ is not a package)."""
    path = _ROOT / "data" / "prepare_dataset.py"
    spec = importlib.util.spec_from_file_location("sentinel_prepare_dataset", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot import {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _norm(col: Any) -> str:
    return " ".join(str(col).split())


def _read_needed_columns(path: Path, feature_columns: Sequence[str]) -> pd.DataFrame:
    needed = _SOURCE_COLUMNS | set(feature_columns)
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            df = pd.read_csv(path, encoding=enc, low_memory=False, usecols=lambda c: _norm(c) in needed)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError(f"cannot decode {path}")
    df.columns = [_norm(c) for c in df.columns]
    return df.loc[:, ~df.columns.duplicated()]


def _cap_per_group(df: pd.DataFrame, group_col: str, max_per_class: Optional[int], seed: int) -> pd.DataFrame:
    if not max_per_class:
        return df
    parts = [g if len(g) <= max_per_class else g.sample(max_per_class, random_state=seed)
             for _, g in df.groupby(group_col, sort=True)]
    return pd.concat(parts).sort_index()


def frame_from_raw(df: pd.DataFrame, feature_columns: Sequence[str], prep=None) -> pd.DataFrame:
    """Any CICIDS2017/Sentinel frame -> feature columns (+protocol) + attack_type + raw_label."""
    df = df.copy()
    df.columns = [_norm(c) for c in df.columns]
    if LABEL_COL not in df.columns:
        if "Label" not in df.columns and "raw_label" not in df.columns:
            raise ValueError("input has no 'attack_type', 'raw_label' or 'Label' column")
        prep = prep or _prepare_module()
        src = df["raw_label"] if "raw_label" in df.columns else df["Label"]
        uniq = {v: prep.map_label_to_attack_type(v) for v in src.dropna().unique()}
        df[LABEL_COL] = src.map(uniq)
        if "raw_label" not in df.columns:
            df["raw_label"] = src.map(lambda v: prep.normalize_raw_label(v))
    out = project_to_sentinel_features(df.replace([np.inf, -np.inf], np.nan), feature_columns, LABEL_COL)
    out["raw_label"] = df["raw_label"].astype(str) if "raw_label" in df.columns else out[LABEL_COL].astype(str)
    out[LABEL_COL] = out[LABEL_COL].astype(str).str.strip().str.lower()
    return out


def load_dataset(input_path: Path, max_per_class: Optional[int] = None, seed: int = 42,
                 feature_columns: Optional[Sequence[str]] = None) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Load a CSV file or folder of CSVs into a training frame. Caps rows per raw label if requested."""
    cols = list(feature_columns or get_config().detection.feature_columns)
    p = Path(input_path)
    if not p.exists():
        raise FileNotFoundError(f"input not found: {p}")
    files = [p] if p.is_file() else sorted(f for f in p.glob("*.csv") if f.is_file())
    if not files:
        raise FileNotFoundError(f"no CSV files in {p}")
    prep = None
    frames: List[pd.DataFrame] = []
    rows_read = 0
    for f in files:
        raw = _read_needed_columns(f, cols)
        rows_read += len(raw)
        if LABEL_COL not in raw.columns and prep is None:
            prep = _prepare_module()
        fr = frame_from_raw(raw, cols, prep)
        frames.append(_cap_per_group(fr, "raw_label", max_per_class, seed))
    df = pd.concat(frames, ignore_index=True)
    df = _cap_per_group(df, "raw_label", max_per_class, seed).reset_index(drop=True)
    bad = ~df[LABEL_COL].isin(ATTACK_TYPES) | df[LABEL_COL].isin(["unknown", "nan", ""])
    info = {"files": [str(f) for f in files], "rows_read": int(rows_read),
            "rows_dropped_unknown_label": int(bad.sum()), "max_per_class": max_per_class}
    df = df[~bad].reset_index(drop=True)
    info["rows_loaded"] = int(len(df))
    return df, info


def synthetic_dataset(rows_per_attack: int = 250, benign_rows: int = 3000, seed: int = 42
                      ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """DEVELOPMENT ONLY: larger synthetic CICIDS-like set from Person 2's generator."""
    prep = _prepare_module()
    raw = prep.generate_dev_sample(seed=seed, rows_per_attack=rows_per_attack, benign_rows=benign_rows)
    clean, _ = prep.inspect_and_clean(raw)
    df = frame_from_raw(clean, list(get_config().detection.feature_columns), prep)
    return df, {"source": "synthetic (data/prepare_dataset.generate_dev_sample)", "rows_loaded": int(len(df)),
                "rows_per_attack": rows_per_attack, "benign_rows": benign_rows, "seed": seed}


def deduplicate(df: pd.DataFrame, feature_columns: Sequence[str]) -> Tuple[pd.DataFrame, int]:
    keys = list(feature_columns) + [LABEL_COL]
    mask = df.duplicated(subset=keys, keep="first")
    return df[~mask].reset_index(drop=True), int(mask.sum())


# --------------------------------------------------------------------------- #
# Model helpers
# --------------------------------------------------------------------------- #
def tune_attack_threshold(proba: np.ndarray, classes: Sequence[str], y_true_attack: np.ndarray,
                          grid: Sequence[float] = tuple(np.round(np.arange(0.10, 0.91, 0.05), 2))
                          ) -> Tuple[float, Dict[str, Any]]:
    """Pick the threshold on 1 - P(normal) that maximises F2 (ties -> higher threshold = fewer alarms)."""
    valid = ~np.isnan(proba).any(axis=1)
    if valid.sum() < 10 or "normal" not in classes or len(set(y_true_attack[valid])) < 2:
        return 0.5, {"method": "default (not enough out-of-bag data)"}
    attack_prob = 1.0 - proba[valid, list(classes).index("normal")]
    yt = y_true_attack[valid]
    best_t, best = 0.5, None
    for t in grid:
        m = binary_metrics(yt, (attack_prob >= t).astype(int))
        key = (m["f2"], t)
        if best is None or key >= (best["f2"], best_t):
            best_t, best = float(t), m
    return best_t, {"method": "max F2 on out-of-bag predictions", "oob_rows": int(valid.sum()),
                    "f2": best["f2"], "recall": best["recall"], "precision": best["precision"]}


def predict_with_threshold(proba: np.ndarray, classes: Sequence[str], threshold: float) -> List[str]:
    classes = list(classes)
    if "normal" not in classes:
        return [classes[i] for i in proba.argmax(axis=1)]
    n_idx = classes.index("normal")
    attack_idx = [i for i in range(len(classes)) if i != n_idx]
    out = []
    for row in proba:
        if attack_idx and 1.0 - row[n_idx] >= threshold:
            out.append(classes[attack_idx[int(np.argmax(row[attack_idx]))]])
        else:
            out.append("normal")
    return out


def train_random_forest(X: np.ndarray, y: np.ndarray, label_classes: Sequence[str], balanced: bool,
                        n_estimators: int, seed: int, n_jobs: int) -> Tuple[RandomForestClassifier, float, Dict]:
    rf = RandomForestClassifier(
        n_estimators=n_estimators, class_weight="balanced_subsample" if balanced else None,
        min_samples_leaf=1, max_features="sqrt", bootstrap=True, oob_score=True,
        n_jobs=n_jobs, random_state=seed)
    import warnings
    with warnings.catch_warnings():   # tiny classes can leave some rows without OOB votes
        warnings.simplefilter("ignore")
        rf.fit(X, y)
    names = [label_classes[int(c)] for c in rf.classes_]
    y_attack = np.array([int(label_classes[int(v)] != "normal") for v in y])
    thr, info = tune_attack_threshold(rf.oob_decision_function_, names, y_attack)
    oob_pred = predict_with_threshold(np.nan_to_num(rf.oob_decision_function_, nan=0.0), names, thr)
    y_names = [label_classes[int(v)] for v in y]
    from sklearn.metrics import f1_score
    info["oob_macro_f1"] = round(float(f1_score(y_names, oob_pred, average="macro", zero_division=0)), 4)
    return rf, thr, info


def train_isolation_forest(X_normal: np.ndarray, X_all_train: np.ndarray, seed: int, n_jobs: int
                           ) -> Tuple[IsolationForest, Dict[str, float]]:
    iso = IsolationForest(n_estimators=200, contamination="auto", random_state=seed, n_jobs=n_jobs)
    iso.fit(X_normal)
    s_all = -iso.score_samples(X_all_train)
    s_norm = -iso.score_samples(X_normal)
    lo, hi = float(np.percentile(s_all, 1)), float(np.percentile(s_all, 99))
    span = hi - lo if hi > lo else 1.0
    params = {"score_min": lo, "score_max": hi,
              # flag = more unusual than 95% of normal training traffic (about 5% false alarms)
              "raw_flag_threshold": float(np.percentile(s_norm, 95)),
              "flag_threshold": float(np.clip((np.percentile(s_norm, 95) - lo) / span, 0, 1))}
    return iso, params


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Main training routine
# --------------------------------------------------------------------------- #
def train(df: pd.DataFrame, data_info: Dict[str, Any], output_model: Path, eval_dir: Path,
          report_path: Optional[Path], test_size: float = 0.2, seed: int = 42, n_estimators: int = 200,
          n_jobs: int = -1, synthetic: bool = False) -> Dict[str, Any]:
    cfg = get_config()
    feature_columns = list(cfg.detection.feature_columns)
    t0 = time.time()

    df, n_dups = deduplicate(df, feature_columns)
    counts_after_dedup = df[LABEL_COL].value_counts().to_dict()
    # a class needs >= 2 rows to appear in both splits; singletons are kept in train only by stratified_split
    tr_idx, te_idx = stratified_split(df[LABEL_COL], test_size=test_size, seed=seed)
    train_df, test_df = df.iloc[tr_idx].reset_index(drop=True), df.iloc[te_idx].reset_index(drop=True)

    pipe = PreprocessingPipeline(feature_columns=feature_columns)
    ts = pipe.fit_transform(train_df, deduplicate=False)
    X_tr, y_tr = ts.X.to_numpy(dtype=float), ts.y.to_numpy()
    label_classes = list(pipe.encoder.classes)

    # ---- candidates -------------------------------------------------------- #
    candidates: Dict[str, Dict[str, Any]] = {}
    for name, balanced in (("rf_balanced", True), ("rf_unweighted", False)):
        rf, thr, info = train_random_forest(X_tr, y_tr, label_classes, balanced, n_estimators, seed, n_jobs)
        candidates[name] = {"estimator": rf, "attack_threshold": thr, "oob": info}

    normal_id = label_classes.index("normal")
    X_norm = X_tr[y_tr == normal_id]
    iso, iso_params = (train_isolation_forest(X_norm, X_tr, seed, n_jobs) if len(X_norm) >= 10 else (None, {}))

    # ---- select on OOB (train) scores only ---------------------------------- #
    best_name = max(("rf_balanced", "rf_unweighted"),
                    key=lambda n: (candidates[n]["oob"].get("f2", 0.0), candidates[n]["oob"]["oob_macro_f1"],
                                   n == "rf_balanced"))

    # ---- evaluate every candidate on the held-out test set ------------------ #
    X_te = pipe.transform(test_df).to_numpy(dtype=float)
    y_te_names = test_df[LABEL_COL].tolist()
    comparison: Dict[str, Any] = {}
    from ml.training.evaluate import evaluate_predictions
    for name in ("rf_balanced", "rf_unweighted"):
        c = candidates[name]
        names = [label_classes[int(k)] for k in c["estimator"].classes_]
        pred = predict_with_threshold(c["estimator"].predict_proba(X_te), names, c["attack_threshold"])
        m = evaluate_predictions(y_te_names, pred)
        comparison[name] = {"attack_threshold": c["attack_threshold"], "oob": c["oob"],
                            "test_binary": {k: m["binary"][k] for k in
                                            ("recall", "precision", "f1", "f2", "false_negative_rate",
                                             "false_positive_rate", "accuracy")},
                            "test_macro_f1": m["multiclass"]["macro_f1"],
                            "test_accuracy": m["multiclass"]["accuracy"]}
    if iso is not None:
        iso_pred = (-iso.score_samples(X_te) >= iso_params["raw_flag_threshold"]).astype(int)
        mb = binary_metrics([int(v != "normal") for v in y_te_names], iso_pred)
        comparison["isolation_forest"] = {
            "note": "unsupervised, attack vs normal only (cannot name the attack type)",
            "test_binary": {k: mb[k] for k in ("recall", "precision", "f1", "f2", "false_negative_rate",
                                               "false_positive_rate", "accuracy")}}

    # ---- bundle -------------------------------------------------------------- #
    chosen = candidates[best_name]
    trained_at = datetime.now(timezone.utc).isoformat()
    bundle: Dict[str, Any] = {
        "format": BUNDLE_FORMAT,
        "model_name": f"sentinel_{best_name}",
        "model_version": cfg.detection.model_version,
        "trained_at": trained_at,
        "feature_columns": feature_columns,
        "model_input_columns": pipe.output_columns,
        "label_classes": label_classes,
        "preprocessor_state": pipe.get_state(),
        "classifier": chosen["estimator"],
        "attack_threshold": chosen["attack_threshold"],
        "anomaly_detector": iso,
        "anomaly_params": iso_params,
        "training_data": {**data_info, "synthetic": synthetic},
        "environment": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                        "pandas": pd.__version__, "numpy": np.__version__},
    }

    # final evaluation through the SAME code path the Detection agent will use
    model = SentinelModel(bundle)
    final = evaluate_model(model, test_df)
    bundle["metrics"] = {"test": {"binary": {k: v for k, v in final["binary"].items() if k != "confusion_matrix"},
                                  "macro_f1": final["multiclass"]["macro_f1"],
                                  "accuracy": final["multiclass"]["accuracy"]}}

    output_model.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, output_model, compress=3)
    SentinelModel.load(output_model)   # sanity check: the saved file loads

    importances = dict(zip(pipe.output_columns, np.round(chosen["estimator"].feature_importances_, 4).tolist()))
    summary = {
        "trained_at": trained_at, "duration_seconds": round(time.time() - t0, 1),
        "model_path": str(output_model), "model_sha256": _sha256(output_model),
        "selected_model": best_name, "attack_threshold": chosen["attack_threshold"],
        "data": {**data_info, "synthetic": synthetic, "duplicates_removed": n_dups,
                 "class_counts_after_dedup": {k: int(v) for k, v in counts_after_dedup.items()},
                 "train_rows": int(len(train_df)), "test_rows": int(len(test_df)),
                 "test_size": test_size, "seed": seed},
        "preprocessing": {"constant_columns": ts.report["feature_analysis"]["constant_columns"]},
        "feature_importances": importances,
        "comparison": comparison,
        "test_metrics": final,
        "anomaly_params": iso_params,
        "environment": bundle["environment"],
    }
    eval_dir.mkdir(parents=True, exist_ok=True)
    (eval_dir / "metrics.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    plot_confusion_matrix(final["multiclass"]["confusion_matrix"], eval_dir / "confusion_matrix.png",
                          "Attack types - test set (row-normalised)")
    plot_confusion_matrix(final["binary"]["confusion_matrix"], eval_dir / "confusion_matrix_binary.png",
                          "Attack vs normal - test set (row-normalised)")
    if report_path is not None:
        report_path.write_text(build_report(summary, eval_dir, report_path), encoding="utf-8")
    return summary


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def build_report(s: Dict[str, Any], eval_dir: Path, report_path: Path) -> str:
    d = s["data"]
    rel = lambda p: Path(p).resolve().relative_to(report_path.parent.resolve()).as_posix() \
        if Path(p).resolve().is_relative_to(report_path.parent.resolve()) else str(p)  # noqa: E731
    warn = ""
    if d.get("synthetic") or "sample" in " ".join(d.get("files", [])):
        warn = ("> **WARNING - development model.** Trained on synthetic/sample data, so the numbers below only "
                "prove that the pipeline works. Retrain on the real CICIDS2017 files before the final demo:\n"
                "> `python -m ml.training.train --input data/raw/ --max-per-class 50000`\n\n")
    comp_rows = []
    for name, c in s["comparison"].items():
        b = c["test_binary"]
        comp_rows.append(f"| {name}{' (selected)' if name == s['selected_model'] else ''} | {b['recall']} | "
                         f"{b['precision']} | {b['f1']} | {b['f2']} | {b['false_negative_rate']} | "
                         f"{b['false_positive_rate']} | {c.get('test_macro_f1', '-')} | {c.get('attack_threshold', '-')} |")
    imp = sorted(s["feature_importances"].items(), key=lambda kv: -kv[1])
    counts = "\n".join(f"| {k} | {v} |" for k, v in sorted(d["class_counts_after_dedup"].items(), key=lambda kv: -kv[1]))
    sel = s["comparison"][s["selected_model"]]["oob"]
    return f"""# Sentinel AI - Model Report

**Owner:** Person 5 (ML Model Developer) · **Trained:** {s['trained_at']} · **Model file:** `ml/models/detector.joblib`

{warn}## 1. Summary

| Item | Value |
|---|---|
| Selected model | `{s['selected_model']}` (RandomForest, {'class_weight=balanced_subsample' if 'balanced' in s['selected_model'] else 'no class weights'}) |
| Attack threshold on 1 - P(normal) | **{s['attack_threshold']}** (tuned for F2 on out-of-bag data: {sel.get('method')}) |
| Secondary detector | IsolationForest trained on normal traffic (gives `anomaly_score`) |
| Input features | the 9 contract columns of `config.detection.feature_columns`, same order |
| Test recall (attacks caught) | **{s['test_metrics']['binary']['recall']}** |
| Missed attacks (false-negative rate) | **{s['test_metrics']['binary']['false_negative_rate']}** |
| False alarms (false-positive rate) | {s['test_metrics']['binary']['false_positive_rate']} |
| Macro F1 across attack types | {s['test_metrics']['multiclass']['macro_f1']} |

## 2. Data

- Source: {d.get('source') or ', '.join(Path(f).name for f in d.get('files', []))}
- Rows loaded: {d.get('rows_loaded')} · exact duplicates removed before splitting: {d['duplicates_removed']}
- Stratified split (seed {d['seed']}): train {d['train_rows']} / test {d['test_rows']} (test size {d['test_size']})
- Preprocessing (Person 4) fitted on the train split only. Columns constant in training: {', '.join(s['preprocessing']['constant_columns']) or 'none'}

| Class (after dedup) | Rows |
|---|---:|
{counts}

## 3. Model comparison (held-out test set)

Selection is made on **out-of-bag training scores** (F2, then macro F1), never on the test set.

| Model | Recall | Precision | F1 | F2 | Missed attacks (FNR) | False alarms (FPR) | Macro F1 | Threshold |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
{chr(10).join(comp_rows)}

Why not accuracy alone: with 80% benign traffic a model that says "normal" every time scores 80% accuracy and
catches nothing. We therefore optimise **recall / F2** (a missed attack is worse than a false alarm) and report
the false-negative rate explicitly.

## 4. Test-set results of the selected model

{metrics_markdown(s['test_metrics'])}

![Confusion matrix]({rel(eval_dir / 'confusion_matrix.png')})
![Binary confusion matrix]({rel(eval_dir / 'confusion_matrix_binary.png')})

## 5. Feature importance

| Feature | Importance |
|---|---:|
{chr(10).join(f'| {k} | {v} |' for k, v in imp)}

Only the flow features carry signal on CICIDS2017: `src_port` (absent from MachineLearningCSV) and the four
`*_1m` windowed features are 0 in flow data (see Person 2/4 docs). This limits how well similar attacks
(e.g. web attacks vs normal HTTP) can be separated. Adding more CICFlowMeter features (packet rates, flag
counts, IAT) would need an ACR on `DEFAULT_FEATURE_COLUMNS` plus matching changes in Ingestion.

## 6. How to load and use the model (Person 6 - Detection agent)

```python
from config import get_config
from core.shared_state import AgentFailure, ErrorCode
from ml.sentinel_model import ModelError, SentinelModel

cfg = get_config()
try:
    model = SentinelModel.load(cfg.model_path())      # ml/models/detector.joblib
except ModelError as exc:                            # exc.code: model_not_found | model_load_failed | feature_mismatch
    raise AgentFailure(ErrorCode(exc.code), str(exc))

preds = model.predict_events(state.events)          # one Prediction per event, same order
for event, p in zip(state.events, preds):
    if p.is_attack and p.confidence >= cfg.detection.confidence_threshold:
        # Detection(event_ids=[event.event_id], attack_type=p.attack_type, confidence=p.confidence,
        #           anomaly_score=p.anomaly_score, model_name=model.model_name,
        #           model_version=cfg.detection.model_version, explanation=p.explanation)
        ...
```

`Prediction` fields: `attack_type` (AttackType value), `is_attack`, `confidence`, `attack_probability`,
`class_probabilities`, `anomaly_score` (0-1), `is_anomalous`, `explanation` (feature -> contribution).

**Threshold note for Person 1 / Person 6:** the model flags an attack when `attack_probability >= {s['attack_threshold']}`,
and then `confidence = attack_probability`. The contract only emits a Detection when
`confidence >= detection.confidence_threshold` (default 0.5). To keep the recall the model was tuned for, set
`detection.confidence_threshold` to **{s['attack_threshold']}** through a config JSON file
(`{{"detection": {{"confidence_threshold": {s['attack_threshold']}}}}}`); no code change is needed.

## 7. Reproduce

```bash
pip install -r requirements.txt
python -m ml.training.train --input data/raw/ --max-per-class 50000     # real CICIDS2017
python -m ml.training.evaluate --input data/raw/                         # re-evaluate a saved model
python -m pytest tests/test_ml_model.py
```

Environment: {', '.join(f'{k} {v}' for k, v in s['environment'].items())} · training time {s['duration_seconds']} s ·
model SHA-256 `{s['model_sha256'][:16]}...`
"""


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Optional[Sequence[str]] = None) -> int:
    cfg = get_config()
    ap = argparse.ArgumentParser(description="Train the Sentinel AI detection model.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", type=Path, help="CICIDS2017 CSV file or folder (raw or cleaned by Person 2)")
    src.add_argument("--dev-synthetic", action="store_true", help="DEVELOPMENT ONLY: synthetic training data")
    ap.add_argument("--max-per-class", type=int, default=None, help="cap rows per raw CICIDS label")
    ap.add_argument("--synthetic-rows-per-attack", type=int, default=250)
    ap.add_argument("--synthetic-benign-rows", type=int, default=3000)
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--n-estimators", type=int, default=200)
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--output", type=Path, default=cfg.model_path(), help="default: ml/models/detector.joblib")
    ap.add_argument("--eval-dir", type=Path, default=_ROOT / "ml" / "evaluation")
    ap.add_argument("--report", type=Path, default=_ROOT / "ml" / "model_report.md")
    args = ap.parse_args(argv)

    if args.dev_synthetic:
        df, info = synthetic_dataset(args.synthetic_rows_per_attack, args.synthetic_benign_rows, args.seed)
    else:
        df, info = load_dataset(args.input, args.max_per_class, args.seed)
    s = train(df, info, args.output, args.eval_dir, args.report, args.test_size, args.seed,
              args.n_estimators, args.n_jobs, synthetic=args.dev_synthetic)
    b = s["test_metrics"]["binary"]
    print(f"selected={s['selected_model']} threshold={s['attack_threshold']} recall={b['recall']} "
          f"precision={b['precision']} FNR={b['false_negative_rate']} "
          f"macro_f1={s['test_metrics']['multiclass']['macro_f1']} -> {s['model_path']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
