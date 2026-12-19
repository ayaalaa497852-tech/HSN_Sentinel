"""
preprocessing/pipeline.py -- Reusable, persistable Sentinel AI preprocessing pipeline.

OWNER: Person 4 (ML Data Preprocessing Engineer).

    pipe = PreprocessingPipeline()                      # feature columns come from config.detection.feature_columns
    ts   = pipe.fit_transform(train_df)                 # TRAINING: drop unusable/duplicate rows, fit, transform
    X    = pipe.transform(new_df_or_log_events)         # INFERENCE: same steps, one output row per input row
    pipe.save("ml/models/preprocessing")                # preprocessor.json + feature_schema.json
    pipe = PreprocessingPipeline.load("ml/models/preprocessing")

Guarantees
    * Output columns are ALWAYS `pipe.output_columns`, in the order of config.detection.feature_columns
      (+ protocol_* columns when include_protocol=True). Input column order does not matter.
    * Fitted values (medians, scaler centre/scale, column lists) are learned from TRAINING data only.
      Split train/test BEFORE calling fit to avoid leakage.
    * Original data is never modified: every step works on copies, and the CLI only READS its input.
    * State is stored as JSON (no pickle): human-readable, diffable and safe to load.

CLI (sample transformed output):
    python -m preprocessing.pipeline --input data/samples/cicids2017_sample.csv --output-dir data/processed
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import numpy as np
import pandas as pd

from preprocessing.cleaner import DataCleaner, PreprocessingError, remove_duplicates
from preprocessing.feature_engineering import (
    ATTACK_TYPES, LOG_COLUMNS, FeatureTransformer, LabelEncoder,
    events_to_frame, project_to_sentinel_features,
)

PREPROCESSING_VERSION = "1.0.0"
STATE_FILE = "preprocessor.json"
SCHEMA_FILE = "feature_schema.json"

try:
    from config import DEFAULT_FEATURE_COLUMNS
except ImportError:  # pragma: no cover
    DEFAULT_FEATURE_COLUMNS = ("duration", "bytes_in", "bytes_out", "src_port", "dst_port",
                               "failed_logins_1m", "conn_count_1m", "unique_dst_ports_1m", "error_rate_1m")


def default_feature_columns() -> List[str]:
    """The columns the Detection agent must use: config.detection.feature_columns."""
    try:
        from config import get_config
        return list(get_config().detection.feature_columns)
    except Exception:  # noqa: BLE001 - config unavailable/invalid -> frozen default
        return list(DEFAULT_FEATURE_COLUMNS)


@dataclass
class TrainingSet:
    X: pd.DataFrame               # scaled features, columns == pipeline.output_columns
    y: Optional[pd.Series]        # int class ids (LabelEncoder), None if no label column
    y_name: Optional[pd.Series]   # AttackType strings
    y_binary: Optional[pd.Series]  # 0 = normal, 1 = attack
    report: Dict[str, Any]


@dataclass
class TransformResult:
    X: pd.DataFrame
    unusable: pd.Series           # rows where EVERY feature was missing/invalid (kept, fully imputed)
    repaired: pd.Series           # rows where at least one value was repaired/imputed
    report: Dict[str, Any]


class PreprocessingPipeline:
    def __init__(self, feature_columns: Optional[Sequence[str]] = None, include_protocol: bool = False,
                 drop_constant: bool = False, label_col: str = "attack_type") -> None:
        cols = list(feature_columns) if feature_columns is not None else default_feature_columns()
        if not cols or len(set(cols)) != len(cols):
            raise PreprocessingError("feature_columns must be non-empty and unique")
        self.feature_columns = cols
        self.label_col = label_col
        self.cleaner = DataCleaner(cols)
        self.transformer = FeatureTransformer(cols, LOG_COLUMNS, include_protocol, drop_constant)
        self.encoder = LabelEncoder(ATTACK_TYPES)
        self.fitted = False
        self.fit_report_: Dict[str, Any] = {}
        self.fitted_at_: Optional[str] = None

    # ------------------------------------------------------------------ #
    @property
    def output_columns(self) -> List[str]:
        return self.transformer.output_columns

    def _require_fitted(self) -> None:
        if not self.fitted:
            raise PreprocessingError("pipeline is not fitted; call fit()/fit_transform() or load()")

    def _to_frame(self, data: Union[pd.DataFrame, Iterable[Any]]) -> pd.DataFrame:
        if isinstance(data, pd.DataFrame):
            return project_to_sentinel_features(data, self.feature_columns, self.label_col)
        return events_to_frame(data, self.feature_columns)

    # ------------------------------------------------------------------ #
    # Training
    # ------------------------------------------------------------------ #
    def fit_transform(self, data: pd.DataFrame, deduplicate: bool = True) -> TrainingSet:
        """Fit every step on `data` (TRAINING rows only) and return the transformed training set."""
        frame = self._to_frame(data)
        has_label = self.label_col in frame.columns
        report: Dict[str, Any] = {"rows_in": int(len(frame)), "deduplicate": bool(deduplicate)}

        sanitized, _, san_report = self.cleaner.sanitize(frame)
        report["sanitize"] = san_report

        keep = ~sanitized.isna().all(axis=1)
        report["rows_dropped_unusable"] = int((~keep).sum())
        if has_label:
            lab = frame[self.label_col]
            bad = lab.isna() | lab.astype(str).str.strip().eq("")
            report["rows_dropped_missing_label"] = int((bad & keep).sum())
            keep &= ~bad
        sanitized, frame = sanitized[keep], frame[keep]

        if deduplicate:
            uniq, dup_report = remove_duplicates(sanitized, frame[self.label_col] if has_label else None)
            report["duplicates"] = dup_report
            sanitized, frame = sanitized[uniq], frame[uniq]
        if sanitized.empty:
            raise PreprocessingError("no usable rows left after cleaning")

        report["values_imputed"] = int(sanitized.isna().sum().sum())
        self.cleaner.fit(sanitized)
        cleaned = self.cleaner.transform(sanitized).data
        protocol = frame["protocol"] if "protocol" in frame.columns else None
        self.transformer.fit(cleaned)
        X = self.transformer.transform(cleaned, protocol).reset_index(drop=True)

        y = y_name = y_bin = None
        if has_label:
            y = self.encoder.encode(frame[self.label_col]).reset_index(drop=True)
            y_name = pd.Series(self.encoder.decode(y), name=self.label_col)
            y_bin = (y != self.encoder.classes.index("normal")).astype("int64").rename("is_attack")
            report["class_counts"] = {k: int(v) for k, v in y_name.value_counts().items()}
        report["rows_out"] = int(len(X))
        report["feature_analysis"] = self.transformer.analysis_
        report["fill_values"] = self.cleaner.fill_values_
        self.fit_report_ = report
        self.fitted = True
        self.fitted_at_ = datetime.now(timezone.utc).isoformat()
        return TrainingSet(X, y, y_name, y_bin, report)

    def fit(self, data: pd.DataFrame, deduplicate: bool = True) -> "PreprocessingPipeline":
        self.fit_transform(data, deduplicate)
        return self

    # ------------------------------------------------------------------ #
    # Inference
    # ------------------------------------------------------------------ #
    def transform_with_report(self, data: Union[pd.DataFrame, Iterable[Any]]) -> TransformResult:
        """Transform without ever dropping rows (row i in == row i out). Unusable rows are flagged."""
        self._require_fitted()
        frame = self._to_frame(data)
        res = self.cleaner.transform(frame[self.feature_columns])
        protocol = frame["protocol"] if "protocol" in frame.columns else None
        X = self.transformer.transform(res.data, protocol)
        if list(X.columns) != self.output_columns:  # defensive: order must never drift
            raise PreprocessingError("output column order mismatch")
        report = dict(res.report)
        report["rows"] = int(len(X))
        return TransformResult(X, res.unusable, res.repaired, report)

    def transform(self, data: Union[pd.DataFrame, Iterable[Any]]) -> pd.DataFrame:
        return self.transform_with_report(data).X

    def transform_events(self, events: Iterable[Any]) -> pd.DataFrame:
        """Convenience for the Detection agent: `pipe.transform_events(state.events)`."""
        return self.transform(list(events))

    def encode_labels(self, labels: pd.Series) -> pd.Series:
        return self.encoder.encode(labels)

    # ------------------------------------------------------------------ #
    # Persistence (JSON, no pickle)
    # ------------------------------------------------------------------ #
    def get_state(self) -> Dict[str, Any]:
        self._require_fitted()
        return {"preprocessing_version": PREPROCESSING_VERSION, "fitted_at": self.fitted_at_,
                "feature_columns": self.feature_columns, "output_columns": self.output_columns,
                "label_col": self.label_col, "label_classes": list(self.encoder.classes),
                "cleaner": self.cleaner.get_state(), "transformer": self.transformer.get_state(),
                "n_training_rows": self.fit_report_.get("rows_out")}

    def save(self, directory: Union[str, Path]) -> Path:
        state = self.get_state()
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        (d / STATE_FILE).write_text(json.dumps(state, indent=2, allow_nan=False), encoding="utf-8")
        schema = {k: state[k] for k in ("preprocessing_version", "fitted_at", "feature_columns",
                                        "output_columns", "label_classes", "n_training_rows")}
        schema["log1p_columns"] = state["transformer"]["log_columns"]
        schema["scaling"] = "RobustScaler-style: (x - median) / IQR after log1p; IQR==0 -> scale 1.0"
        (d / SCHEMA_FILE).write_text(json.dumps(schema, indent=2), encoding="utf-8")
        return d

    @classmethod
    def load(cls, directory: Union[str, Path],
             expected_feature_columns: Optional[Sequence[str]] = None) -> "PreprocessingPipeline":
        """Load and verify. Raises PreprocessingError if the saved columns differ from the expected ones
        (default: config.detection.feature_columns) -- i.e. the ErrorCode.FEATURE_MISMATCH situation."""
        path = Path(directory) / STATE_FILE
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PreprocessingError(f"cannot read preprocessing state {str(path)!r}: {exc}") from exc
        expected = list(expected_feature_columns) if expected_feature_columns is not None else default_feature_columns()
        if state["feature_columns"] != expected:
            raise PreprocessingError(
                f"feature_mismatch: saved columns {state['feature_columns']} != expected {expected}")
        t = state["transformer"]
        pipe = cls(state["feature_columns"], t["include_protocol"], t["drop_constant"], state["label_col"])
        pipe.cleaner = DataCleaner.from_state(state["cleaner"])
        pipe.transformer = FeatureTransformer.from_state(t)
        pipe.encoder = LabelEncoder(state["label_classes"])
        pipe.fitted, pipe.fitted_at_ = True, state.get("fitted_at")
        pipe.fit_report_ = {"rows_out": state.get("n_training_rows")}
        if pipe.output_columns != state["output_columns"]:
            raise PreprocessingError("feature_mismatch: output columns differ from saved schema")
        return pipe


# --------------------------------------------------------------------------- #
# Utilities + CLI
# --------------------------------------------------------------------------- #
def stratified_split(labels: pd.Series, test_size: float = 0.2, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """Deterministic stratified split -> (train_positions, test_positions). Rare classes keep >=1 train row."""
    if not 0.0 < test_size < 1.0:
        raise ValueError("test_size must be in (0, 1)")
    rng = np.random.default_rng(seed)
    labels = labels.reset_index(drop=True)
    train: List[int] = []
    test: List[int] = []
    for _, grp in labels.groupby(labels, sort=True):
        idx = grp.index.to_numpy().copy()
        rng.shuffle(idx)
        n_test = int(round(len(idx) * test_size)) if len(idx) > 1 else 0
        n_test = min(n_test, len(idx) - 1)
        test.extend(idx[:n_test])
        train.extend(idx[n_test:])
    return np.sort(np.array(train, dtype=int)), np.sort(np.array(test, dtype=int))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_csv(path: Path) -> pd.DataFrame:
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return pd.read_csv(path, encoding=enc, low_memory=False)
        except UnicodeDecodeError:
            continue
    raise PreprocessingError(f"cannot decode {path}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Sentinel AI preprocessing: fit on a train split, write sample output.")
    p.add_argument("--input", type=Path, required=True, help="CICIDS2017 CSV (raw/cleaned/Sentinel table). Read-only.")
    p.add_argument("--output-dir", type=Path, default=Path("data/processed"))
    p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-dedupe", action="store_true")
    p.add_argument("--include-protocol", action="store_true")
    args = p.parse_args(argv)

    out_dir = args.output_dir
    outputs = [out_dir / "sample_transformed.csv", out_dir / "preprocessing_report.json"]
    if any(o.resolve() == args.input.resolve() for o in outputs):
        raise SystemExit("Refusing to overwrite the input dataset.")
    before = _sha256(args.input)

    df = _read_csv(args.input)
    frame = project_to_sentinel_features(df, default_feature_columns(), "attack_type")
    if "attack_type" not in frame.columns:
        raise SystemExit("input has no 'attack_type' column (run data/prepare_dataset.py first)")
    tr, te = stratified_split(frame["attack_type"], args.test_size, args.seed)

    pipe = PreprocessingPipeline(include_protocol=args.include_protocol)
    ts = pipe.fit_transform(df.iloc[tr], deduplicate=not args.no_dedupe)
    test = pipe.transform_with_report(df.iloc[te])
    y_te = pipe.encode_labels(frame["attack_type"].iloc[te]).reset_index(drop=True)

    def block(split: str, X: pd.DataFrame, y: pd.Series) -> pd.DataFrame:
        b = X.reset_index(drop=True).copy()
        names = pd.Series(pipe.encoder.decode(y))
        b.insert(0, "is_attack", (y != pipe.encoder.classes.index("normal")).astype(int).to_numpy())
        b.insert(0, "label_id", y.to_numpy())
        b.insert(0, "attack_type", names.to_numpy())
        b.insert(0, "split", split)
        return b

    result = pd.concat([block("train", ts.X, ts.y), block("test", test.X, y_te)], ignore_index=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    result.round(6).to_csv(outputs[0], index=False)
    pipe.save(out_dir / "artifacts")
    report = {"input": str(args.input), "input_sha256": before, "seed": args.seed, "test_size": args.test_size,
              "train_rows": int(len(tr)), "test_rows": int(len(te)), "output_columns": pipe.output_columns,
              "fit": ts.report, "test_transform": test.report}
    report["input_unchanged"] = _sha256(args.input) == before
    outputs[1].write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"train={len(tr)} test={len(te)} -> {outputs[0]}  (input unchanged: {report['input_unchanged']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
