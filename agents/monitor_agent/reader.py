from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pandas as pd

from core.shared_state import ErrorCode, utc_now_iso

FEATURE_COLUMNS_9: Tuple[str, ...] = (
    "duration",
    "bytes_in",
    "bytes_out",
    "src_port",
    "dst_port",
    "failed_logins_1m",
    "conn_count_1m",
    "unique_dst_ports_1m",
    "error_rate_1m",
)

PROTOCOL_MAP: Dict[str, str] = {
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "0": "hopopt",
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
}


# Other spellings of the same CICFlowMeter columns.
HEADER_ALIASES = {'Src IP': 'Source IP', 'Dst IP': 'Destination IP', 'Src Port': 'Source Port', 'Dst Port': 'Destination Port', 'Fwd Packets Length Total': 'Total Length of Fwd Packets', 'Bwd Packets Length Total': 'Total Length of Bwd Packets', 'TotLen Fwd Pkts': 'Total Length of Fwd Packets', 'TotLen Bwd Pkts': 'Total Length of Bwd Packets', 'Packet Length Min': 'Min Packet Length', 'Packet Length Max': 'Max Packet Length', 'Pkt Len Min': 'Min Packet Length', 'Pkt Len Max': 'Max Packet Length', 'Tot Fwd Pkts': 'Total Fwd Packets', 'Tot Bwd Pkts': 'Total Backward Packets', 'Flow Byts/s': 'Flow Bytes/s', 'Flow Pkts/s': 'Flow Packets/s', 'Fwd Header Len': 'Fwd Header Length', 'Bwd Header Len': 'Bwd Header Length', 'Fwd Pkts/s': 'Fwd Packets/s', 'Bwd Pkts/s': 'Bwd Packets/s', 'FIN Flag Cnt': 'FIN Flag Count', 'SYN Flag Cnt': 'SYN Flag Count', 'RST Flag Cnt': 'RST Flag Count', 'PSH Flag Cnt': 'PSH Flag Count', 'ACK Flag Cnt': 'ACK Flag Count', 'URG Flag Cnt': 'URG Flag Count', 'ECE Flag Cnt': 'ECE Flag Count'}


def clean_cicids_headers(columns: List[Any]) -> List[str]:
    """Strip whitespace and collapse repeated spaces in CSV column names."""
    return [re.sub(r"\s+", " ", str(col).strip()) for col in columns]


def _read_csv_df(csv_path: Path) -> pd.DataFrame:
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return pd.read_csv(csv_path, encoding=enc, low_memory=False)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Unable to decode CSV file: {csv_path}")


def _to_float_or_none(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if math.isnan(num) or math.isinf(num):
        return None
    return num


def _to_int_or_none(val: Any) -> Optional[int]:
    num = _to_float_or_none(val)
    if num is None:
        return None
    return int(num)


def _normalize_protocol(val: Any) -> Optional[str]:
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return None
    key = str(val).strip().lower()
    if not key:
        return None
    return PROTOCOL_MAP.get(key, key)


_SLASH_DATE = re.compile(
    r"^(\d{1,2})/(\d{1,2})/(\d{4})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s*([AaPp])\.?[Mm]\.?)?$")


def _parse_slash_date(match) -> pd.Timestamp:
    """CICIDS2017 writes day/month/year. Month/day is accepted only when day/month is impossible.

    The CICIDS2017 capture (3-7 July 2017, working hours) uses a 12-hour clock without AM/PM,
    so hours 1-7 on those dates are afternoon hours.
    """
    first, second, year, hour, minute, second_, meridiem = match.groups()
    day, month, hour = int(first), int(second), int(hour)
    if month > 12:
        day, month = month, day
    if meridiem:
        hour = hour % 12 + (12 if meridiem.lower() == "p" else 0)
    elif int(year) == 2017 and month == 7 and 3 <= day <= 7 and 1 <= hour <= 7:
        hour += 12
    return pd.Timestamp(year=int(year), month=month, day=day, hour=hour, minute=int(minute),
                        second=int(second_ or 0), tz="UTC")


def _normalize_timestamp(val: Any) -> str:
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return utc_now_iso()
    text = str(val).strip()
    if not text:
        return utc_now_iso()
    if text.endswith("Z"):
        return text[:-1] + "+00:00"
    try:
        slash = _SLASH_DATE.match(text)
        if slash:
            dt = _parse_slash_date(slash)
        else:
            dt = pd.to_datetime(text, utc=True)
        if pd.isna(dt):
            return utc_now_iso()
        return dt.isoformat()
    except Exception:
        return utc_now_iso()


def normalize_row_to_event_dict(
    row: Dict[str, Any],
    source_name: str,
    row_index: int,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Normalize a single CICIDS2017 or raw flow record into LogEvent fields."""
    if not isinstance(row, dict) or not row:
        return None, {
            "source": source_name,
            "row_index": row_index,
            "code": ErrorCode.PARSE_ERROR.value,
            "reason": "Record is empty or not a dictionary",
            "raw": row,
        }

    cleaned_row = {re.sub(r"\s+", " ", str(k).strip()): v for k, v in row.items()}
    cleaned_row = {HEADER_ALIASES.get(k, k): v for k, v in cleaned_row.items()}
    if "Fwd Header Length" in cleaned_row and "Fwd Header Length.1" in cleaned_row:
        cleaned_row.pop("Fwd Header Length.1", None)

    raw_duration_us = _to_float_or_none(cleaned_row.get("Flow Duration"))
    if raw_duration_us is None and "duration" in cleaned_row:
        dur_sec_direct = _to_float_or_none(cleaned_row.get("duration"))
        duration_sec = max(0.0, dur_sec_direct) if dur_sec_direct is not None else 0.0
    else:
        if raw_duration_us is None:
            return None, {
                "source": source_name,
                "row_index": row_index,
                "code": ErrorCode.VALIDATION_ERROR.value,
                "reason": "Missing or non-numeric Flow Duration",
                "raw": str(cleaned_row),
            }
        duration_sec = max(0.0, raw_duration_us / 1_000_000.0)

    bwd_bytes_val = _to_float_or_none(
        cleaned_row.get("Total Length of Bwd Packets", cleaned_row.get("bytes_in", 0.0))
    )
    fwd_bytes_val = _to_float_or_none(
        cleaned_row.get("Total Length of Fwd Packets", cleaned_row.get("bytes_out", 0.0))
    )
    if bwd_bytes_val is None or fwd_bytes_val is None:
        return None, {
            "source": source_name,
            "row_index": row_index,
            "code": ErrorCode.VALIDATION_ERROR.value,
            "reason": "Invalid byte counters (NaN/Inf/non-numeric)",
            "raw": str(cleaned_row),
        }

    bytes_in = max(0, int(round(bwd_bytes_val)))
    bytes_out = max(0, int(round(fwd_bytes_val)))

    src_port_raw = _to_int_or_none(cleaned_row.get("Source Port", cleaned_row.get("src_port")))
    dst_port_raw = _to_int_or_none(cleaned_row.get("Destination Port", cleaned_row.get("dst_port")))

    src_port = max(0, min(65535, src_port_raw)) if src_port_raw is not None else 0
    dst_port = max(0, min(65535, dst_port_raw)) if dst_port_raw is not None else 0

    failed_logins_1m = float(_to_float_or_none(cleaned_row.get("failed_logins_1m")) or 0.0)
    conn_count_1m = float(_to_float_or_none(cleaned_row.get("conn_count_1m")) or 0.0)
    unique_dst_ports_1m = float(_to_float_or_none(cleaned_row.get("unique_dst_ports_1m")) or 0.0)
    error_rate_1m = float(_to_float_or_none(cleaned_row.get("error_rate_1m")) or 0.0)

    features: Dict[str, float] = {
        "duration": float(duration_sec),
        "bytes_in": float(bytes_in),
        "bytes_out": float(bytes_out),
        "src_port": float(src_port),
        "dst_port": float(dst_port),
        "failed_logins_1m": failed_logins_1m,
        "conn_count_1m": conn_count_1m,
        "unique_dst_ports_1m": unique_dst_ports_1m,
        "error_rate_1m": error_rate_1m,
    }

    src_ip_val = cleaned_row.get("Source IP", cleaned_row.get("src_ip"))
    dst_ip_val = cleaned_row.get("Destination IP", cleaned_row.get("dst_ip"))
    src_ip = (
        str(src_ip_val).strip()
        if src_ip_val is not None
        and not (isinstance(src_ip_val, float) and math.isnan(src_ip_val))
        and str(src_ip_val).strip()
        else None
    )
    dst_ip = (
        str(dst_ip_val).strip()
        if dst_ip_val is not None
        and not (isinstance(dst_ip_val, float) and math.isnan(dst_ip_val))
        and str(dst_ip_val).strip()
        else None
    )

    protocol = _normalize_protocol(cleaned_row.get("Protocol", cleaned_row.get("protocol")))
    timestamp = _normalize_timestamp(cleaned_row.get("Timestamp", cleaned_row.get("timestamp")))

    label_val = cleaned_row.get("raw_label", cleaned_row.get("Label", cleaned_row.get("label")))
    label = (
        str(label_val).strip()
        if label_val is not None and not (isinstance(label_val, float) and math.isnan(label_val))
        else None
    )

    attack_type_val = cleaned_row.get("attack_type")
    event_type = str(attack_type_val).strip() if attack_type_val else "network_flow"

    attributes: Dict[str, Any] = {}
    for k, v in cleaned_row.items():
        if k in {
            "Timestamp", "timestamp", "Source IP", "src_ip",
            "Destination IP", "dst_ip", "Source Port", "src_port",
            "Destination Port", "dst_port", "Protocol", "protocol",
            "Label", "label", "raw_label", "Flow Duration",
            "Total Length of Bwd Packets", "Total Length of Fwd Packets",
            "bytes_in", "bytes_out", "duration", "User", "Host",
        }:
            continue
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            attributes[k] = None
        else:
            attributes[k] = v

    payload: Dict[str, Any] = {
        "timestamp": timestamp,
        "user": str(cleaned_row.get("User") or "").strip() or None if isinstance(cleaned_row.get("User"), str) else None,
        "host": str(cleaned_row.get("Host") or "").strip() or None if isinstance(cleaned_row.get("Host"), str) else None,
        "source": source_name,
        "event_type": event_type,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "bytes_in": bytes_in,
        "bytes_out": bytes_out,
        "duration": float(duration_sec),
        "label": label,
        "features": features,
        "attributes": attributes,
        "raw": str(cleaned_row),
    }
    return payload, None


def iter_csv_batches(
    csv_path: Path,
    batch_size: int = 50,
) -> Iterator[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]:
    """Yield (valid_payloads, rejected_records) in batches of size `batch_size`."""
    if batch_size <= 0:
        raise ValueError("batch_size must be > 0")

    df = _read_csv_df(csv_path)
    df.columns = clean_cicids_headers(list(df.columns))
    if "Fwd Header Length" in df.columns and "Fwd Header Length.1" in df.columns:
        df = df.drop(columns=["Fwd Header Length.1"])

    valid_batch: List[Dict[str, Any]] = []
    rejected_batch: List[Dict[str, Any]] = []

    records = df.to_dict(orient="records")
    for idx, row in enumerate(records):
        payload, rejected = normalize_row_to_event_dict(
            row=row,
            source_name=csv_path.name,
            row_index=idx,
        )
        if rejected is not None:
            rejected_batch.append(rejected)
        elif payload is not None:
            valid_batch.append(payload)

        if (len(valid_batch) + len(rejected_batch)) >= batch_size:
            yield valid_batch, rejected_batch
            valid_batch = []
            rejected_batch = []

    if valid_batch or rejected_batch:
        yield valid_batch, rejected_batch
