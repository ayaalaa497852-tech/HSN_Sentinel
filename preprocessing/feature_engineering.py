"""
preprocessing/feature_engineering.py -- Projection, encoding, selection and scaling.

OWNER: Person 4 (ML Data Preprocessing Engineer).

Contents
    project_to_sentinel_features()  CICIDS2017 (raw or cleaned) / Sentinel table -> the 9 canonical columns
    events_to_frame()               LogEvent objects or dicts -> the same frame (inference path)
    LabelEncoder                    fixed AttackType <-> int mapping (never depends on the data)
    FeatureTransformer              log1p on skewed columns + robust scaling (+ optional protocol one-hot)

Feature order is ALWAYS the order of `feature_columns` (config.detection.feature_columns). Input column
order is irrelevant. Nothing here touches the caller's data (everything works on copies).
Third-party dependencies: pandas, numpy only.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd

from preprocessing.cleaner import PreprocessingError

try:  # the frozen vocabulary lives in core.shared_state
    from core.shared_state import AttackType
    ATTACK_TYPES: Tuple[str, ...] = tuple(e.value for e in AttackType)
except ImportError:  # pragma: no cover - standalone fallback, same order as AttackType v1.0.0
    ATTACK_TYPES = ("normal", "dos", "port_scan", "brute_force", "malware", "data_exfiltration",
                    "privilege_escalation", "phishing", "anomaly", "unknown")

# Heavy-tailed columns -> log1p before scaling (all are >= 0 after cleaning).
LOG_COLUMNS: Tuple[str, ...] = ("duration", "bytes_in", "bytes_out", "failed_logins_1m",
                                "conn_count_1m", "unique_dst_ports_1m")
WINDOWED_COLUMNS: Tuple[str, ...] = ("failed_logins_1m", "conn_count_1m",
                                     "unique_dst_ports_1m", "error_rate_1m")
PROTOCOL_CATEGORIES: Tuple[str, ...] = ("tcp", "udp", "icmp", "other")
_PROTOCOL_CODES = {"6": "tcp", "17": "udp", "1": "icmp"}


# --------------------------------------------------------------------------- #
# Projection
# --------------------------------------------------------------------------- #
def normalize_protocol(value: Any) -> str:
    """6/'TCP'/'tcp' -> 'tcp'; 17 -> 'udp'; 1 -> 'icmp'; anything else -> 'other'."""
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "other"
    text = str(value).strip().lower()
    if text.endswith(".0"):
        text = text[:-2]
    text = _PROTOCOL_CODES.get(text, text)
    return text if text in PROTOCOL_CATEGORIES[:-1] else "other"


def _strip_headers(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out.columns = [" ".join(str(c).split()) for c in out.columns]
    return out.loc[:, ~out.columns.duplicated(keep="first")]


def project_to_sentinel_features(df: pd.DataFrame, feature_columns: Sequence[str],
                                 label_col: str = "attack_type") -> pd.DataFrame:
    """Return a NEW frame: `feature_columns` (in that order) [+ 'protocol'] [+ label_col].

    Column sources (first match wins), mirroring data/prepare_dataset.py:
        already a Sentinel column ............ used as is
        duration ................ Flow Duration / 1e6      (CICFlowMeter microseconds -> seconds)
        bytes_in ................ Total Length of Bwd Packets
        bytes_out ............... Total Length of Fwd Packets
        src_port / dst_port ..... Source Port / Destination Port   (src_port -> 0.0 when absent)
        failed_logins_1m, conn_count_1m, unique_dst_ports_1m, error_rate_1m -> 0.0 (flow CSVs have none)
    Any other missing column raises PreprocessingError.
    """
    src = _strip_headers(df)
    out = pd.DataFrame(index=src.index)
    missing: List[str] = []
    for col in feature_columns:
        if col in src.columns:
            out[col] = src[col]
        elif col == "duration" and "Flow Duration" in src.columns:
            out[col] = pd.to_numeric(src["Flow Duration"], errors="coerce") / 1_000_000.0
        elif col == "bytes_in" and "Total Length of Bwd Packets" in src.columns:
            out[col] = src["Total Length of Bwd Packets"]
        elif col == "bytes_out" and "Total Length of Fwd Packets" in src.columns:
            out[col] = src["Total Length of Fwd Packets"]
        elif col == "dst_port" and "Destination Port" in src.columns:
            out[col] = src["Destination Port"]
        elif col == "src_port":
            out[col] = src["Source Port"] if "Source Port" in src.columns else 0.0
        elif col in WINDOWED_COLUMNS:
            out[col] = 0.0
        else:
            missing.append(col)
    if missing:
        raise PreprocessingError(f"cannot build feature columns {missing} from the given data")
    for name in ("protocol", "Protocol"):
        if name in src.columns:
            out["protocol"] = src[name]
            break
    if label_col in src.columns:
        out[label_col] = src[label_col]
    return out


def events_to_frame(events: Iterable[Any], feature_columns: Sequence[str]) -> pd.DataFrame:
    """LogEvent objects (or dicts) -> frame. Missing feature keys become NaN (imputed + reported later)."""
    rows: List[Dict[str, Any]] = []
    for ev in events:
        get = (lambda k, d=None: ev.get(k, d)) if isinstance(ev, dict) else (lambda k, d=None: getattr(ev, k, d))
        feats = get("features", {}) or {}
        row: Dict[str, Any] = {c: feats.get(c, np.nan) for c in feature_columns}
        row["protocol"] = get("protocol", None)
        rows.append(row)
    return pd.DataFrame(rows, columns=list(feature_columns) + ["protocol"])


# --------------------------------------------------------------------------- #
# Label encoding
# --------------------------------------------------------------------------- #
class LabelEncoder:
    """AttackType string <-> int, fixed by the enum order so ids never depend on the training data."""

    def __init__(self, classes: Sequence[str] = ATTACK_TYPES) -> None:
        self.classes: Tuple[str, ...] = tuple(classes)
        self._index = {c: i for i, c in enumerate(self.classes)}

    def encode(self, labels: pd.Series) -> pd.Series:
        names = labels.astype(str).str.strip().str.lower()
        unknown = ~names.isin(self._index)
        names = names.mask(unknown, "unknown") if "unknown" in self._index else names
        bad = names[~names.isin(self._index)]
        if len(bad):
            raise PreprocessingError(f"labels not in vocabulary: {sorted(set(bad))}")
        return names.map(self._index).astype("int64")

    def decode(self, ids: Sequence[int]) -> List[str]:
        return [self.classes[int(i)] for i in ids]


# --------------------------------------------------------------------------- #
# Scaling / selection
# --------------------------------------------------------------------------- #
class FeatureTransformer:
    """log1p on skewed columns -> robust scaling ((x - median) / IQR) -> optional protocol one-hot.

    Robust scaling is used because network flow data is heavy tailed (a few huge DoS flows would
    squash a standard scaler). A column with IQR 0 gets scale 1.0, so it is only centred.
    Feature selection: all canonical columns are kept by default (the contract fixes the 9 columns and
    their order). `drop_constant=True` removes train-constant columns; constants are always REPORTED.
    """

    def __init__(self, feature_columns: Sequence[str], log_columns: Sequence[str] = LOG_COLUMNS,
                 include_protocol: bool = False, drop_constant: bool = False) -> None:
        self.feature_columns: List[str] = list(feature_columns)
        self.log_columns: List[str] = [c for c in log_columns if c in self.feature_columns]
        self.include_protocol = bool(include_protocol)
        self.drop_constant = bool(drop_constant)
        self.center_: Dict[str, float] | None = None
        self.scale_: Dict[str, float] | None = None
        self.selected_columns_: List[str] | None = None
        self.constant_columns_: List[str] = []
        self.analysis_: Dict[str, Any] = {}

    # ---- helpers --------------------------------------------------------- #
    def _log(self, X: pd.DataFrame) -> pd.DataFrame:
        out = X[self.feature_columns].astype("float64").copy()
        for col in self.log_columns:
            out[col] = np.log1p(out[col].clip(lower=0.0))
        return out

    @property
    def protocol_columns(self) -> List[str]:
        return [f"protocol_{c}" for c in PROTOCOL_CATEGORIES] if self.include_protocol else []

    @property
    def output_columns(self) -> List[str]:
        if self.selected_columns_ is None:
            raise PreprocessingError("FeatureTransformer is not fitted")
        return list(self.selected_columns_) + self.protocol_columns

    # ---- fit / transform ------------------------------------------------- #
    def fit(self, X: pd.DataFrame) -> "FeatureTransformer":
        Z = self._log(X)
        if Z.empty:
            raise PreprocessingError("cannot fit on zero rows")
        q1, med, q3 = (Z.quantile(q) for q in (0.25, 0.5, 0.75))
        iqr = (q3 - q1).to_numpy()
        self.center_ = {c: float(med[c]) for c in self.feature_columns}
        self.scale_ = {c: float(s) if s > 0 else 1.0 for c, s in zip(self.feature_columns, iqr)}
        self.constant_columns_ = [c for c in self.feature_columns if Z[c].nunique(dropna=False) <= 1]
        keep = [c for c in self.feature_columns if not (self.drop_constant and c in self.constant_columns_)]
        if not keep:
            raise PreprocessingError("feature selection removed every column")
        self.selected_columns_ = keep
        corr_pairs: List[List[Any]] = []
        live = [c for c in keep if c not in self.constant_columns_]
        if len(live) > 1:
            corr = Z[live].corr().abs()
            for i, a in enumerate(live):
                for b in live[i + 1:]:
                    if corr.loc[a, b] >= 0.95:
                        corr_pairs.append([a, b, round(float(corr.loc[a, b]), 4)])
        self.analysis_ = {"constant_columns": self.constant_columns_,
                          "dropped_columns": [c for c in self.feature_columns if c not in keep],
                          "high_correlation_pairs(>=0.95)": corr_pairs}
        return self

    def transform(self, X: pd.DataFrame, protocol: Optional[pd.Series] = None) -> pd.DataFrame:
        if self.center_ is None or self.scale_ is None or self.selected_columns_ is None:
            raise PreprocessingError("FeatureTransformer is not fitted")
        Z = self._log(X)
        for col in self.feature_columns:
            Z[col] = (Z[col] - self.center_[col]) / self.scale_[col]
        out = Z[self.selected_columns_]
        if self.include_protocol:
            names = (protocol if protocol is not None else pd.Series("other", index=X.index)).map(normalize_protocol)
            for cat in PROTOCOL_CATEGORIES:
                out = out.assign(**{f"protocol_{cat}": (names == cat).astype("float64")})
        return out

    # ---- persistence ----------------------------------------------------- #
    def get_state(self) -> Dict[str, Any]:
        return {"feature_columns": self.feature_columns, "log_columns": self.log_columns,
                "include_protocol": self.include_protocol, "drop_constant": self.drop_constant,
                "center": self.center_, "scale": self.scale_, "selected_columns": self.selected_columns_,
                "constant_columns": self.constant_columns_, "analysis": self.analysis_}

    @classmethod
    def from_state(cls, s: Dict[str, Any]) -> "FeatureTransformer":
        obj = cls(s["feature_columns"], s["log_columns"], s["include_protocol"], s["drop_constant"])
        obj.center_, obj.scale_ = dict(s["center"]), dict(s["scale"])
        obj.selected_columns_ = list(s["selected_columns"])
        obj.constant_columns_ = list(s["constant_columns"])
        obj.analysis_ = dict(s.get("analysis", {}))
        return obj
