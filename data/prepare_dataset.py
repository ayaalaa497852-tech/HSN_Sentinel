"""
data/prepare_dataset.py -- Reproducible CICIDS2017 dataset preparation pipeline for Sentinel AI.

OWNER: Person 2 (Cybersecurity Dataset Engineer).
SCOPE: Dataset inspection, transparent cleaning, AttackType label mapping, Sentinel AI feature
       projection, stratified sample creation, and synthetic development-sample generation.

Rules & Guarantees:
    * Does NOT implement ML models.
    * Does NOT modify config.py, core/shared_state.py, or any agent module.
    * Does NOT silently drop records: every missing, infinite, negative, or duplicate anomaly is
      counted, flagged, and written to a structured JSON audit report.
    * Reproducible: deterministic ordering and seeded sampling (--seed).

Usage (from project root `sentinel_ai/`):
    # 1. Generate a realistic small development/testing sample (no raw UNB files required):
    python data/prepare_dataset.py --generate-dev-sample

    # 2. Prepare one or more CICIDS2017 CSV files (or a directory of CSVs):
    python data/prepare_dataset.py --input data/raw/ --output data/processed/cicids2017_clean.csv \\
        --sentinel-output data/processed/cicids2017_sentinel.csv \\
        --sample-output data/samples/cicids2017_sample.csv \\
        --report-output data/processed/preparation_report.json
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd

# Allow running both from project root (`python data/prepare_dataset.py`) and as an importable module.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

try:
    from config import DEFAULT_FEATURE_COLUMNS, get_config
except ImportError:  # pragma: no cover - standalone fallback
    DEFAULT_FEATURE_COLUMNS = (
        "duration", "bytes_in", "bytes_out", "src_port", "dst_port",
        "failed_logins_1m", "conn_count_1m", "unique_dst_ports_1m", "error_rate_1m",
    )
    get_config = None  # type: ignore[assignment]

try:
    from core.shared_state import AttackType
except ImportError:  # pragma: no cover - standalone fallback
    AttackType = None  # type: ignore[assignment]

logger = logging.getLogger("sentinel.prepare_dataset")

# --------------------------------------------------------------------------- #
# Constants & Canonical Mappings
# --------------------------------------------------------------------------- #
# Mapping from normalized CICIDS2017 label (lowercased) -> Sentinel AI AttackType string value.
# Every value MUST exist in core.shared_state.AttackType.
CICIDS2017_LABEL_MAP: Dict[str, str] = {
    "benign": "normal",
    "dos hulk": "dos",
    "ddos": "dos",
    "dos goldeneye": "dos",
    "dos slowloris": "dos",
    "dos slowhttptest": "dos",
    "portscan": "port_scan",
    "ftp-patator": "brute_force",
    "ssh-patator": "brute_force",
    "web attack - brute force": "brute_force",
    "bot": "malware",
    "heartbleed": "data_exfiltration",
    "infiltration": "privilege_escalation",
    "web attack - xss": "anomaly",
    "web attack - sql injection": "anomaly",
}

# Canonical display names for the 15 CICIDS2017 classes
CANONICAL_RAW_LABELS: Dict[str, str] = {
    "benign": "BENIGN",
    "dos hulk": "DoS Hulk",
    "ddos": "DDoS",
    "dos goldeneye": "DoS GoldenEye",
    "dos slowloris": "DoS slowloris",
    "dos slowhttptest": "DoS Slowhttptest",
    "portscan": "PortScan",
    "ftp-patator": "FTP-Patator",
    "ssh-patator": "SSH-Patator",
    "web attack - brute force": "Web Attack - Brute Force",
    "web attack - xss": "Web Attack - XSS",
    "web attack - sql injection": "Web Attack - Sql Injection",
    "bot": "Bot",
    "infiltration": "Infiltration",
    "heartbleed": "Heartbleed",
}

# Columns where negative values are physically impossible (excludes Init_Win_bytes_* where -1 is a valid sentinel)
NON_NEGATIVE_COLUMNS: Tuple[str, ...] = (
    "Destination Port",
    "Source Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Fwd Header Length",
    "Bwd Header Length",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "Average Packet Size",
    "Flow IAT Min",
    "min_seg_size_forward",
)

# Representative subset of key CICIDS2017 columns included in the compact development sample
SAMPLE_CICIDS_COLUMNS: Tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd Header Length",
    "Bwd Header Length",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Label",
)

VALID_INF_POLICIES = ("replace_nan", "cap", "drop")
VALID_NAN_POLICIES = ("impute_median", "drop")


# --------------------------------------------------------------------------- #
# Label Normalization & Mapping
# --------------------------------------------------------------------------- #
def normalize_raw_label(label: Any) -> str:
    """Normalize CICIDS2017 raw label strings (fixes Windows-1252 dash mojibake & spacing)."""
    if pd.isna(label):
        return "UNKNOWN"
    text = str(label).strip()
    # Replace mojibake / en-dash / em-dash / replacement character with ASCII hyphen
    text = re.sub(r"[\u2013\u2014\ufffd\x96\x97]+", "-", text)
    # Normalize spacing around "Web Attack - ..."
    text = re.sub(r"\s*-\s*", " - ", text) if "web attack" in text.lower() else text
    text = re.sub(r"\s+", " ", text).strip()
    canonical = CANONICAL_RAW_LABELS.get(text.lower())
    return canonical if canonical is not None else text


def map_label_to_attack_type(raw_label: str) -> str:
    """Map a normalized CICIDS2017 label to a frozen Sentinel AI AttackType string value."""
    key = normalize_raw_label(raw_label).lower()
    mapped = CICIDS2017_LABEL_MAP.get(key, "unknown")
    if AttackType is not None:
        # Validate against frozen enum so contract drift is caught immediately
        mapped = AttackType(mapped).value
    return mapped


# --------------------------------------------------------------------------- #
# Loading & Column Cleaning
# --------------------------------------------------------------------------- #
def _read_csv_with_fallback(path: Path, nrows: Optional[int] = None) -> Tuple[pd.DataFrame, str]:
    """Read a CSV file trying UTF-8 first, then Windows-1252 / Latin-1."""
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            df = pd.read_csv(path, encoding=enc, low_memory=False, nrows=nrows)
            return df, enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Unable to decode CSV file {path} with utf-8, cp1252, or latin-1")


def discover_csv_files(input_path: Path) -> List[Path]:
    """Resolve a single CSV path or recursively discover sorted *.csv files in a directory."""
    if not input_path.exists():
        raise FileNotFoundError(f"Input path does not exist: {input_path}")
    if input_path.is_file():
        if input_path.suffix.lower() != ".csv":
            raise ValueError(f"Expected a .csv file, got: {input_path}")
        return [input_path]
    files = sorted(p for p in input_path.glob("*.csv") if p.is_file())
    if not files:
        raise FileNotFoundError(f"No .csv files found in directory: {input_path}")
    return files


def clean_column_names(df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Strip whitespace from column headers and remove the known duplicate Fwd Header Length column."""
    original_cols = list(df.columns)
    cleaned_cols = [re.sub(r"\s+", " ", str(c).strip()) for c in original_cols]
    renamed_count = sum(1 for a, b in zip(original_cols, cleaned_cols) if a != b)

    df = df.copy()
    df.columns = cleaned_cols

    dropped_duplicates: List[str] = []
    # Pandas renames duplicate 'Fwd Header Length' to 'Fwd Header Length.1' on read
    if "Fwd Header Length" in df.columns and "Fwd Header Length.1" in df.columns:
        df = df.drop(columns=["Fwd Header Length.1"])
        dropped_duplicates.append("Fwd Header Length.1")

    # Handle any exact duplicate column names that survive cleaning
    dup_mask = df.columns.duplicated(keep="first")
    if dup_mask.any():
        extra_dups = list(df.columns[dup_mask])
        df = df.loc[:, ~dup_mask]
        dropped_duplicates.extend(extra_dups)

    return df, {
        "renamed_columns_count": renamed_count,
        "dropped_duplicate_columns": dropped_duplicates,
    }


def load_cicids2017(input_path: Path, max_rows_per_file: Optional[int] = None) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Load one or more CICIDS2017 CSV files and return concatenated DataFrame + load metadata."""
    files = discover_csv_files(input_path)
    frames: List[pd.DataFrame] = []
    file_stats: List[Dict[str, Any]] = []

    for csv_file in files:
        raw_df, encoding_used = _read_csv_with_fallback(csv_file, nrows=max_rows_per_file)
        clean_df, col_info = clean_column_names(raw_df)
        clean_df["_source_file"] = csv_file.name
        frames.append(clean_df)
        file_stats.append({
            "file": csv_file.name,
            "encoding": encoding_used,
            "rows": int(len(clean_df)),
            "columns": int(len(clean_df.columns) - 1),
            **col_info,
        })
        logger.info("Loaded %s (%d rows, encoding=%s)", csv_file.name, len(clean_df), encoding_used)

    combined = pd.concat(frames, axis=0, ignore_index=True)
    return combined, {"files_loaded": len(files), "file_details": file_stats, "total_raw_rows": int(len(combined))}


# --------------------------------------------------------------------------- #
# Inspection & Transparent Cleaning
# --------------------------------------------------------------------------- #
def inspect_and_clean(
    df: pd.DataFrame,
    inf_policy: str = "replace_nan",
    nan_policy: str = "impute_median",
    clip_negatives: bool = True,
    deduplicate: bool = False,
    drop_constant_cols: bool = False,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Inspect and clean a CICIDS2017 DataFrame with full audit reporting (no silent drops)."""
    if inf_policy not in VALID_INF_POLICIES:
        raise ValueError(f"inf_policy must be one of {VALID_INF_POLICIES}, got {inf_policy!r}")
    if nan_policy not in VALID_NAN_POLICIES:
        raise ValueError(f"nan_policy must be one of {VALID_NAN_POLICIES}, got {nan_policy!r}")

    df, col_audit = clean_column_names(df)
    if "Label" not in df.columns:
        raise ValueError("Dataset is missing required 'Label' column after header normalization.")

    report: Dict[str, Any] = {
        "rows_before": int(len(df)),
        "columns_before": int(len(df.columns)),
        "column_cleaning": col_audit,
        "policies": {
            "inf_policy": inf_policy,
            "nan_policy": nan_policy,
            "clip_negatives": clip_negatives,
            "deduplicate": deduplicate,
            "drop_constant_cols": drop_constant_cols,
        },
    }

    # 1. Normalize labels & map to Sentinel AI AttackType
    df["raw_label"] = df["Label"].apply(normalize_raw_label)
    df["attack_type"] = df["raw_label"].apply(map_label_to_attack_type)
    df["is_attack"] = (df["attack_type"] != "normal").astype(int)

    unknown_labels = sorted(
        df.loc[df["attack_type"] == "unknown", "raw_label"].dropna().unique().tolist()
    )
    report["label_distribution_before"] = {
        str(k): int(v) for k, v in df["raw_label"].value_counts().items()
    }
    report["attack_type_distribution_before"] = {
        str(k): int(v) for k, v in df["attack_type"].value_counts().items()
    }
    report["unmapped_raw_labels"] = unknown_labels

    # Identify numeric feature columns (exclude labels & helper columns)
    meta_cols = {"Label", "raw_label", "attack_type", "is_attack", "_source_file", "has_invalid_values",
                 "Flow ID", "Source IP", "Destination IP", "Timestamp"}
    feature_cols = [c for c in df.columns if c not in meta_cols]

    # Coerce numeric feature columns cleanly (non-numeric garbage -> NaN, counted below)
    for col in feature_cols:
        if not pd.api.types.is_numeric_dtype(df[col]):
            df[col] = pd.to_numeric(df[col], errors="coerce")

    # Track per-row anomaly flag so downstream consumers can always tell which rows were repaired
    invalid_row_mask = pd.Series(False, index=df.index)

    # 2. Infinite values audit & handling
    inf_counts_by_col: Dict[str, int] = {}
    inf_row_mask = pd.Series(False, index=df.index)
    for col in feature_cols:
        col_vals = df[col].to_numpy(dtype=float, copy=False)
        is_inf = np.isinf(col_vals)
        cnt = int(is_inf.sum())
        if cnt > 0:
            inf_counts_by_col[col] = cnt
            inf_row_mask |= pd.Series(is_inf, index=df.index)

    invalid_row_mask |= inf_row_mask
    report["infinite_values"] = {
        "rows_affected": int(inf_row_mask.sum()),
        "attack_rows_affected": int((inf_row_mask & (df["is_attack"] == 1)).sum()),
        "by_column": inf_counts_by_col,
    }

    if inf_row_mask.any():
        if inf_policy == "replace_nan":
            df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)
        elif inf_policy == "cap":
            for col in inf_counts_by_col:
                finite_vals = df.loc[np.isfinite(df[col]), col]
                cap_hi = float(finite_vals.quantile(0.999)) if len(finite_vals) else 0.0
                cap_lo = float(finite_vals.quantile(0.001)) if len(finite_vals) else 0.0
                df[col] = df[col].replace(np.inf, cap_hi).replace(-np.inf, cap_lo)
        elif inf_policy == "drop":
            dropped_by_class = {
                str(k): int(v) for k, v in df.loc[inf_row_mask, "raw_label"].value_counts().items()
            }
            report["infinite_values"]["dropped_by_class"] = dropped_by_class
            df = df.loc[~inf_row_mask].copy()
            invalid_row_mask = invalid_row_mask.loc[df.index]

    # 3. Missing (NaN) values audit & handling
    nan_counts_by_col = {
        col: int(df[col].isna().sum()) for col in feature_cols if int(df[col].isna().sum()) > 0
    }
    nan_row_mask = df[feature_cols].isna().any(axis=1)
    invalid_row_mask |= nan_row_mask
    report["missing_values"] = {
        "rows_affected": int(nan_row_mask.sum()),
        "attack_rows_affected": int((nan_row_mask & (df["is_attack"] == 1)).sum()),
        "by_column": nan_counts_by_col,
    }

    if nan_row_mask.any():
        if nan_policy == "impute_median":
            imputed_medians: Dict[str, float] = {}
            for col in nan_counts_by_col:
                med = df[col].median()
                fill_val = 0.0 if pd.isna(med) else float(med)
                df[col] = df[col].fillna(fill_val)
                imputed_medians[col] = fill_val
            report["missing_values"]["imputed_medians"] = imputed_medians
        elif nan_policy == "drop":
            dropped_by_class = {
                str(k): int(v) for k, v in df.loc[nan_row_mask, "raw_label"].value_counts().items()
            }
            report["missing_values"]["dropped_by_class"] = dropped_by_class
            df = df.loc[~nan_row_mask].copy()
            invalid_row_mask = invalid_row_mask.loc[df.index]

    # 4. Physically impossible negative values audit & handling
    neg_counts_by_col: Dict[str, int] = {}
    neg_row_mask = pd.Series(False, index=df.index)
    for col in NON_NEGATIVE_COLUMNS:
        if col in df.columns:
            is_neg = df[col] < 0
            cnt = int(is_neg.sum())
            if cnt > 0:
                neg_counts_by_col[col] = cnt
                neg_row_mask |= is_neg
                if clip_negatives:
                    df[col] = df[col].clip(lower=0)

    invalid_row_mask |= neg_row_mask
    report["negative_values"] = {
        "rows_affected": int(neg_row_mask.sum()),
        "clipped_to_zero": clip_negatives,
        "by_column": neg_counts_by_col,
    }

    df["has_invalid_values"] = invalid_row_mask.astype(bool)

    # 5. Exact duplicate rows audit (never silently dropped unless deduplicate=True)
    dup_subset = [c for c in df.columns if c not in {"_source_file", "has_invalid_values"}]
    dup_mask = df.duplicated(subset=dup_subset, keep="first")
    dup_count = int(dup_mask.sum())
    report["duplicate_rows"] = {
        "detected": dup_count,
        "attack_duplicates_detected": int((dup_mask & (df["is_attack"] == 1)).sum()),
        "removed": False,
    }
    if deduplicate and dup_count > 0:
        report["duplicate_rows"]["removed_by_class"] = {
            str(k): int(v) for k, v in df.loc[dup_mask, "raw_label"].value_counts().items()
        }
        df = df.loc[~dup_mask].copy()
        report["duplicate_rows"]["removed"] = True

    # 6. Constant (zero-variance) columns audit
    constant_cols = [col for col in feature_cols if col in df.columns and df[col].nunique(dropna=False) <= 1]
    report["constant_columns"] = {
        "detected": constant_cols,
        "removed": False,
    }
    if drop_constant_cols and constant_cols:
        df = df.drop(columns=constant_cols)
        report["constant_columns"]["removed"] = True

    # Final summary stats
    df = df.reset_index(drop=True)
    report["rows_after"] = int(len(df))
    report["rows_dropped_total"] = int(report["rows_before"] - report["rows_after"])
    report["columns_after"] = int(len(df.columns))
    report["label_distribution_after"] = {
        str(k): int(v) for k, v in df["raw_label"].value_counts().items()
    }
    report["attack_type_distribution_after"] = {
        str(k): int(v) for k, v in df["attack_type"].value_counts().items()
    }
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
    return df, report


# --------------------------------------------------------------------------- #
# Sentinel AI Feature Projection
# --------------------------------------------------------------------------- #
def build_sentinel_feature_table(df: pd.DataFrame) -> pd.DataFrame:
    """Project cleaned CICIDS2017 rows onto Sentinel AI's frozen DEFAULT_FEATURE_COLUMNS + labels."""
    out = pd.DataFrame(index=df.index)

    # duration: microseconds -> seconds
    if "Flow Duration" in df.columns:
        out["duration"] = (df["Flow Duration"].astype(float).clip(lower=0.0)) / 1_000_000.0
    else:
        out["duration"] = 0.0

    # bytes_in / bytes_out
    out["bytes_in"] = (
        df["Total Length of Bwd Packets"].astype(float).clip(lower=0.0)
        if "Total Length of Bwd Packets" in df.columns else 0.0
    )
    out["bytes_out"] = (
        df["Total Length of Fwd Packets"].astype(float).clip(lower=0.0)
        if "Total Length of Fwd Packets" in df.columns else 0.0
    )

    # Ports
    out["src_port"] = (
        df["Source Port"].astype(float).clip(lower=0.0, upper=65535.0)
        if "Source Port" in df.columns else 0.0
    )
    out["dst_port"] = (
        df["Destination Port"].astype(float).clip(lower=0.0, upper=65535.0)
        if "Destination Port" in df.columns else 0.0
    )

    # Windowed features (populated by IngestionAgent when temporal/source streams exist; 0.0 per contract)
    for windowed_col in ("failed_logins_1m", "conn_count_1m", "unique_dst_ports_1m", "error_rate_1m"):
        out[windowed_col] = 0.0

    # Enforce exact column order from config.DEFAULT_FEATURE_COLUMNS
    ordered_cols = list(DEFAULT_FEATURE_COLUMNS)
    out = out[ordered_cols].astype(float)

    # Attach ground-truth & audit columns
    out["raw_label"] = df["raw_label"].astype(str)
    out["attack_type"] = df["attack_type"].astype(str)
    out["is_attack"] = df["is_attack"].astype(int)
    out["has_invalid_values"] = df["has_invalid_values"].astype(bool)
    return out


# --------------------------------------------------------------------------- #
# Stratified Sampling (Preserves Rare Attack Classes)
# --------------------------------------------------------------------------- #
def create_stratified_sample(
    df: pd.DataFrame,
    sample_size: int = 150,
    seed: int = 42,
    min_per_class: int = 5,
    label_col: str = "raw_label",
) -> pd.DataFrame:
    """Create a deterministic stratified sample that preserves rare attack categories."""
    if sample_size <= 0:
        raise ValueError(f"sample_size must be > 0, got {sample_size}")
    if len(df) <= sample_size:
        return df.copy().reset_index(drop=True)

    rng = np.random.default_rng(seed)
    groups = {label: grp for label, grp in df.groupby(label_col, sort=True)}
    counts = {label: len(grp) for label, grp in groups.items()}

    # First pass: guarantee up to min_per_class for every class (never drop rare classes)
    alloc: Dict[str, int] = {label: min(cnt, min_per_class) for label, cnt in counts.items()}
    allocated = sum(alloc.values())

    if allocated > sample_size:
        # Scale down proportionally if total min_per_class exceeds requested sample_size, keeping >=1 per class
        alloc = {label: 1 for label in counts}
        allocated = len(alloc)

    remaining = max(0, sample_size - allocated)
    if remaining > 0:
        surplus = {label: counts[label] - alloc[label] for label in counts}
        total_surplus = sum(surplus.values())
        if total_surplus > 0:
            for label in sorted(surplus):
                if surplus[label] == 0 or remaining == 0:
                    continue
                extra = min(surplus[label], int(round(remaining * (surplus[label] / total_surplus))))
                alloc[label] += extra
            # Adjust rounding drift on the largest class with remaining capacity
            drift = sample_size - sum(alloc.values())
            for label in sorted(counts, key=lambda k: counts[k], reverse=True):
                if drift == 0:
                    break
                if drift > 0:
                    can_add = min(drift, counts[label] - alloc[label])
                    alloc[label] += can_add
                    drift -= can_add
                else:
                    can_sub = min(-drift, max(0, alloc[label] - 1))
                    alloc[label] -= can_sub
                    drift += can_sub

    parts: List[pd.DataFrame] = []
    for label in sorted(groups):
        grp = groups[label]
        k = min(len(grp), alloc[label])
        if k > 0:
            chosen_idx = rng.choice(grp.index.to_numpy(), size=k, replace=False)
            parts.append(df.loc[np.sort(chosen_idx)])

    return pd.concat(parts, axis=0, ignore_index=True)


# --------------------------------------------------------------------------- #
# Synthetic Development Sample Generator (Schema-Accurate CICIDS2017)
# --------------------------------------------------------------------------- #
def generate_dev_sample(seed: int = 42, rows_per_attack: int = 8, benign_rows: int = 38) -> pd.DataFrame:
    """Generate a realistic, deterministic CICIDS2017-schema sample CSV for development & testing.

    Covers BENIGN + all 14 CICIDS2017 attack categories (total = 150 rows by default).
    """
    rng = np.random.default_rng(seed)

    # (label, dst_ports, dur_us_range, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes, syn, rst, fin, psh, ack)
    profiles: List[Tuple[str, Sequence[int], Tuple[int, int], Tuple[int, int], Tuple[int, int],
                         Tuple[int, int], Tuple[int, int], int, int, int, int, int]] = [
        ("BENIGN", (80, 443, 53, 22), (5_000, 1_500_000), (4, 20), (4, 25), (300, 4000), (500, 12000), 1, 0, 1, 1, 1),
        ("DoS Hulk", (80, 443), (500_000, 99_000_000), (6, 15), (4, 10), (300, 1200), (11000, 12000), 0, 0, 1, 1, 1),
        ("DDoS", (80,), (200_000, 15_000_000), (3, 12), (0, 6), (26, 300), (0, 11607), 0, 0, 0, 1, 1),
        ("DoS GoldenEye", (80,), (5_000_000, 20_000_000), (5, 12), (4, 8), (350, 900), (3500, 11600), 1, 0, 1, 1, 1),
        ("DoS slowloris", (80,), (60_000_000, 119_000_000), (8, 25), (2, 8), (200, 800), (0, 200), 1, 0, 0, 1, 1),
        ("DoS Slowhttptest", (80,), (30_000_000, 110_000_000), (6, 20), (1, 5), (150, 600), (0, 150), 1, 0, 0, 1, 1),
        ("PortScan", (21, 22, 23, 80, 443, 445, 3389, 8080), (10, 500), (1, 2), (1, 2), (0, 12), (0, 12), 1, 1, 0, 0, 1),
        ("FTP-Patator", (21,), (100_000, 10_000_000), (8, 18), (10, 22), (80, 300), (200, 600), 1, 0, 1, 1, 1),
        ("SSH-Patator", (22,), (500_000, 15_000_000), (15, 35), (20, 45), (1500, 4000), (2000, 5500), 1, 0, 1, 1, 1),
        ("Web Attack - Brute Force", (80, 443), (1_000_000, 8_000_000), (10, 25), (8, 20), (1200, 4500), (2000, 8000), 1, 0, 1, 1, 1),
        ("Web Attack - XSS", (80, 443), (500_000, 6_000_000), (6, 18), (6, 15), (900, 3500), (1500, 6500), 1, 0, 1, 1, 1),
        ("Web Attack - Sql Injection", (80, 443), (400_000, 5_000_000), (6, 15), (5, 14), (800, 3200), (1200, 5000), 1, 0, 1, 1, 1),
        ("Bot", (8080, 443, 80), (50_000, 500_000), (3, 8), (3, 8), (180, 600), (120, 500), 1, 0, 1, 1, 1),
        ("Infiltration", (444, 445, 80), (10_000_000, 90_000_000), (40, 200), (30, 180), (8000, 80000), (4000, 50000), 1, 0, 1, 1, 1),
        ("Heartbleed", (444, 443), (100_000_000, 119_000_000), (2000, 3000), (1500, 2500), (10000, 25000), (6_000_000, 8_000_000), 1, 0, 0, 1, 1),
    ]

    rows: List[Dict[str, Any]] = []
    for prof in profiles:
        (label, ports, dur_r, fp_r, bp_r, fb_r, bb_r, syn, rst, fin, psh, ack) = prof
        count = benign_rows if label == "BENIGN" else rows_per_attack
        for _ in range(count):
            dst_port = int(rng.choice(ports))
            dur = int(rng.integers(dur_r[0], dur_r[1] + 1))
            fwd_pkts = int(rng.integers(fp_r[0], fp_r[1] + 1))
            bwd_pkts = int(rng.integers(bp_r[0], bp_r[1] + 1))
            fwd_bytes = float(rng.integers(fb_r[0], fb_r[1] + 1))
            bwd_bytes = float(rng.integers(bb_r[0], bb_r[1] + 1))
            tot_pkts = max(1, fwd_pkts + bwd_pkts)
            tot_bytes = fwd_bytes + bwd_bytes
            dur_sec = max(dur / 1_000_000.0, 1e-6)

            fwd_mean = round(fwd_bytes / max(1, fwd_pkts), 3)
            bwd_mean = round(bwd_bytes / max(1, bwd_pkts), 3) if bwd_pkts > 0 else 0.0
            pkt_mean = round(tot_bytes / tot_pkts, 3)

            rows.append({
                "Destination Port": dst_port,
                "Flow Duration": dur,
                "Total Fwd Packets": fwd_pkts,
                "Total Backward Packets": bwd_pkts,
                "Total Length of Fwd Packets": fwd_bytes,
                "Total Length of Bwd Packets": bwd_bytes,
                "Fwd Packet Length Max": round(fwd_mean * 1.5, 2),
                "Fwd Packet Length Min": round(fwd_mean * 0.2, 2),
                "Fwd Packet Length Mean": fwd_mean,
                "Bwd Packet Length Max": round(bwd_mean * 1.5, 2),
                "Bwd Packet Length Min": round(bwd_mean * 0.2, 2),
                "Bwd Packet Length Mean": bwd_mean,
                "Flow Bytes/s": round(tot_bytes / dur_sec, 4),
                "Flow Packets/s": round(tot_pkts / dur_sec, 4),
                "Flow IAT Mean": round(dur / max(1, tot_pkts - 1), 3),
                "Flow IAT Std": round(dur / max(2, tot_pkts), 3),
                "Fwd Header Length": fwd_pkts * 32,
                "Bwd Header Length": bwd_pkts * 32,
                "Min Packet Length": round(min(fwd_mean, bwd_mean) * 0.2, 2),
                "Max Packet Length": round(max(fwd_mean, bwd_mean) * 1.5, 2),
                "Packet Length Mean": pkt_mean,
                "FIN Flag Count": fin,
                "SYN Flag Count": syn,
                "RST Flag Count": rst,
                "PSH Flag Count": psh,
                "ACK Flag Count": ack,
                "Average Packet Size": pkt_mean,
                "Init_Win_bytes_forward": int(rng.choice([29200, 8192, 65535, 1024])),
                "Init_Win_bytes_backward": int(rng.choice([29200, 8192, 235, -1])),
                "Label": label,
            })

    return pd.DataFrame(rows, columns=list(SAMPLE_CICIDS_COLUMNS))


# --------------------------------------------------------------------------- #
# End-to-End Orchestration & CLI
# --------------------------------------------------------------------------- #
def prepare_dataset(
    input_path: Path,
    output_path: Optional[Path] = None,
    sentinel_output_path: Optional[Path] = None,
    sample_output_path: Optional[Path] = None,
    report_output_path: Optional[Path] = None,
    inf_policy: str = "replace_nan",
    nan_policy: str = "impute_median",
    clip_negatives: bool = True,
    deduplicate: bool = False,
    drop_constant_cols: bool = False,
    sample_size: int = 150,
    seed: int = 42,
    max_rows_per_file: Optional[int] = None,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Run the full reproducible dataset preparation pipeline."""
    raw_df, load_info = load_cicids2017(input_path, max_rows_per_file=max_rows_per_file)
    clean_df, clean_report = inspect_and_clean(
        raw_df,
        inf_policy=inf_policy,
        nan_policy=nan_policy,
        clip_negatives=clip_negatives,
        deduplicate=deduplicate,
        drop_constant_cols=drop_constant_cols,
    )
    full_report = {"load": load_info, "cleaning": clean_report}

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        clean_df.to_csv(output_path, index=False)
        full_report["cleaned_output_path"] = str(output_path)

    if sentinel_output_path is not None:
        sentinel_df = build_sentinel_feature_table(clean_df)
        sentinel_output_path.parent.mkdir(parents=True, exist_ok=True)
        sentinel_df.to_csv(sentinel_output_path, index=False)
        full_report["sentinel_output_path"] = str(sentinel_output_path)

    if sample_output_path is not None:
        sample_df = create_stratified_sample(clean_df, sample_size=sample_size, seed=seed)
        sample_output_path.parent.mkdir(parents=True, exist_ok=True)
        sample_df.to_csv(sample_output_path, index=False)
        full_report["sample_output_path"] = str(sample_output_path)
        full_report["sample_rows"] = int(len(sample_df))

    if report_output_path is not None:
        report_output_path.parent.mkdir(parents=True, exist_ok=True)
        report_output_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")

    return clean_df, full_report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sentinel AI — Reproducible CICIDS2017 Dataset Preparation Tool (Person 2)"
    )
    parser.add_argument("--input", type=Path, help="Path to a CICIDS2017 CSV file or directory of CSVs.")
    parser.add_argument("--output", type=Path, help="Output CSV path for the full cleaned dataset.")
    parser.add_argument("--sentinel-output", type=Path, help="Output CSV path projected to DEFAULT_FEATURE_COLUMNS.")
    parser.add_argument("--sample-output", type=Path, help="Output CSV path for a stratified development sample.")
    parser.add_argument("--report-output", type=Path, help="Output JSON path for the transparent cleaning audit report.")
    parser.add_argument("--inf-policy", choices=VALID_INF_POLICIES, default="replace_nan")
    parser.add_argument("--nan-policy", choices=VALID_NAN_POLICIES, default="impute_median")
    parser.add_argument("--no-clip-negatives", action="store_true", help="Do not clip negative values to 0.")
    parser.add_argument("--deduplicate", action="store_true", help="Explicitly remove exact duplicate rows (logged).")
    parser.add_argument("--drop-constant-cols", action="store_true", help="Explicitly drop zero-variance columns (logged).")
    parser.add_argument("--sample-size", type=int, default=150)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-rows-per-file", type=int, default=None)
    parser.add_argument(
        "--generate-dev-sample",
        action="store_true",
        help="Generate synthetic CICIDS2017-schema sample at config.paths.sample_data_dir/cicids2017_sample.csv.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _build_parser().parse_args(argv)

    cfg = get_config() if get_config is not None else None

    if args.generate_dev_sample:
        sample_dir = cfg.resolve_path(cfg.paths.sample_data_dir) if cfg else Path("data/samples")
        target = args.sample_output or (sample_dir / "cicids2017_sample.csv")
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_sample = generate_dev_sample(seed=args.seed)
        clean_sample, report = inspect_and_clean(raw_sample)
        clean_sample.to_csv(target, index=False)
        logger.info("Generated development sample (%d rows, %d classes) -> %s",
                    len(clean_sample), clean_sample["raw_label"].nunique(), target)
        if args.report_output:
            args.report_output.parent.mkdir(parents=True, exist_ok=True)
            args.report_output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return 0

    if not args.input:
        raise SystemExit("Error: provide --input <csv_or_dir> or --generate-dev-sample")

    _, report = prepare_dataset(
        input_path=args.input,
        output_path=args.output,
        sentinel_output_path=args.sentinel_output,
        sample_output_path=args.sample_output,
        report_output_path=args.report_output,
        inf_policy=args.inf_policy,
        nan_policy=args.nan_policy,
        clip_negatives=not args.no_clip_negatives,
        deduplicate=args.deduplicate,
        drop_constant_cols=args.drop_constant_cols,
        sample_size=args.sample_size,
        seed=args.seed,
        max_rows_per_file=args.max_rows_per_file,
    )
    logger.info(
        "Preparation complete: %d -> %d rows (dropped=%d)",
        report["cleaning"]["rows_before"],
        report["cleaning"]["rows_after"],
        report["cleaning"]["rows_dropped_total"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
