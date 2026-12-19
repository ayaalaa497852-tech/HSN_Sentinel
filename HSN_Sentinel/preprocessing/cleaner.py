"""
preprocessing/cleaner.py -- Missing / invalid value handling for Sentinel AI features.

OWNER: Person 4 (ML Data Preprocessing Engineer).

Works ONLY on the canonical feature columns (config.DEFAULT_FEATURE_COLUMNS). Every method returns
NEW objects; the caller's DataFrame is never modified and no file is ever written here.

Policy (identical at training and inference time, so the model sees the same distribution):
    non-numeric text       -> NaN            (counted)
    +inf / -inf            -> NaN            (counted)
    negative values        -> 0.0            (counted; all 9 Sentinel features are non-negative)
    ports                  -> clipped to [0, 65535]
    error_rate_1m          -> clipped to [0, 1]
    NaN                    -> train-set median (ports -> 0), learned in fit() and reused at inference
    row with ALL features NaN -> "unusable": dropped only during training, only FLAGGED at inference
                               (inference must keep one output row per input row)
Duplicates are removed by `remove_duplicates()`, which the pipeline calls during TRAINING only.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd

PORT_COLUMNS: Tuple[str, ...] = ("src_port", "dst_port")
RATIO_COLUMNS: Tuple[str, ...] = ("error_rate_1m",)


class PreprocessingError(ValueError):
    """Raised when data cannot be preprocessed (missing columns, schema mismatch, bad state)."""


@dataclass
class CleanResult:
    data: pd.DataFrame          # sanitized (and, for transform(), NaN-filled) feature columns only
    unusable: pd.Series         # bool: every feature was missing/invalid
    repaired: pd.Series         # bool: at least one value was repaired or imputed
    report: Dict[str, Any]


class DataCleaner:
    def __init__(self, feature_columns: Sequence[str]) -> None:
        self.feature_columns: List[str] = list(feature_columns)
        self.fill_values_: Dict[str, float] | None = None

    # ------------------------------------------------------------------ #
    def require_columns(self, df: pd.DataFrame) -> None:
        missing = [c for c in self.feature_columns if c not in df.columns]
        if missing:
            raise PreprocessingError(f"missing required feature columns: {missing}")

    def sanitize(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series, Dict[str, Any]]:
        """Repair impossible values. Returns (features_with_NaN_kept, repaired_mask, report)."""
        self.require_columns(df)
        out = pd.DataFrame(index=df.index)
        repaired = pd.Series(False, index=df.index)
        by_col: Dict[str, Dict[str, int]] = {}
        totals = {"non_numeric": 0, "infinite": 0, "negative_clipped": 0,
                  "out_of_range_clipped": 0, "missing": 0}
        for col in self.feature_columns:
            raw = df[col]
            num = pd.to_numeric(raw, errors="coerce").astype("float64")
            missing = raw.isna()
            non_numeric = num.isna() & ~missing
            inf = pd.Series(np.isinf(num.to_numpy()), index=df.index)
            num = num.mask(inf)
            neg = num < 0
            num = num.mask(neg, 0.0)
            over = pd.Series(False, index=df.index)
            if col in PORT_COLUMNS:
                over = num > 65535.0
                num = num.mask(over, 65535.0)
            elif col in RATIO_COLUMNS:
                over = num > 1.0
                num = num.mask(over, 1.0)
            counts = {"non_numeric": int(non_numeric.sum()), "infinite": int(inf.sum()),
                      "negative_clipped": int(neg.sum()), "out_of_range_clipped": int(over.sum()),
                      "missing": int(missing.sum())}
            if any(counts.values()):
                by_col[col] = counts
            for k, v in counts.items():
                totals[k] += v
            repaired |= missing | non_numeric | inf | neg | over
            out[col] = num
        report = {"totals": totals, "by_column": by_col, "rows_repaired": int(repaired.sum())}
        return out, repaired, report

    # ------------------------------------------------------------------ #
    def fit(self, df: pd.DataFrame) -> "DataCleaner":
        """Learn the imputation values (column medians; ports -> 0) from TRAINING data only."""
        clean, _, _ = self.sanitize(df)
        fills: Dict[str, float] = {}
        for col in self.feature_columns:
            med = clean[col].median()
            fills[col] = 0.0 if (col in PORT_COLUMNS or pd.isna(med)) else float(med)
        self.fill_values_ = fills
        return self

    def transform(self, df: pd.DataFrame) -> CleanResult:
        if self.fill_values_ is None:
            raise PreprocessingError("DataCleaner is not fitted")
        clean, repaired, report = self.sanitize(df)
        unusable = clean.isna().all(axis=1)
        filled = clean.fillna(self.fill_values_)
        report["rows_unusable"] = int(unusable.sum())
        return CleanResult(filled, unusable, repaired, report)

    # ------------------------------------------------------------------ #
    def get_state(self) -> Dict[str, Any]:
        return {"feature_columns": self.feature_columns, "fill_values": self.fill_values_}

    @classmethod
    def from_state(cls, state: Dict[str, Any]) -> "DataCleaner":
        obj = cls(state["feature_columns"])
        obj.fill_values_ = dict(state["fill_values"])
        return obj


def remove_duplicates(features: pd.DataFrame, labels: pd.Series | None = None
                      ) -> Tuple[pd.Series, Dict[str, Any]]:
    """Return (keep_mask, report). A duplicate = identical features AND identical label.

    Same features with a DIFFERENT label are kept on purpose (they are conflicting evidence, not
    redundancy). Call this on training data only.
    """
    frame = features if labels is None else pd.concat([features, labels.rename("__label__")], axis=1)
    dup = frame.duplicated(keep="first")
    report: Dict[str, Any] = {"duplicates_removed": int(dup.sum())}
    if labels is not None and dup.any():
        report["removed_by_label"] = {str(k): int(v) for k, v in labels[dup].value_counts().items()}
    return ~dup, report
