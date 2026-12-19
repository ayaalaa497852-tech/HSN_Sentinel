# CICIDS2017 Data Dictionary — Sentinel AI

**Owner:** Person 2 (Cybersecurity Dataset Engineer) · **References:** `config.py` (`DEFAULT_FEATURE_COLUMNS`), `core/shared_state.py` (`LogEvent`, `AttackType`)

This dictionary documents:
1. **Sentinel AI Canonical Output Columns** produced by `data/prepare_dataset.py` for downstream `IngestionAgent` and `ml/training/`.
2. **CICIDS2017 Raw Flow Features** grouped by functional category (all 78 raw features + `Label` from [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) `MachineLearningCSV.zip`).

---

## 1. Sentinel AI Aligned Feature & Label Columns

Per `config.py` (`DEFAULT_FEATURE_COLUMNS`) and `docs/integration_contracts.md` section 3, every `LogEvent.features` dict must contain **all 9 keys** as `float` (`0.0` when unavailable). `prepare_dataset.py` can emit a Sentinel-aligned projection (`--sentinel-output`) containing these exact columns plus audit and label metadata:

| Column Name | Data Type | Range / Values | Source in CICIDS2017 | Notes & Transformation |
|---|---|---|---|---|
| `duration` | `float64` | `>= 0.0` (seconds) | `Flow Duration` | Divided by `1_000_000.0` (CICFlowMeter records microseconds; `LogEvent.duration` is in seconds). Negative values clipped to `0.0`. |
| `bytes_in` | `float64` | `>= 0.0` | `Total Length of Bwd Packets` | Backward (inbound) payload bytes. Non-negative float. |
| `bytes_out` | `float64` | `>= 0.0` | `Total Length of Fwd Packets` | Forward (outbound) payload bytes. Non-negative float. |
| `src_port` | `float64` | `0.0` – `65535.0` | `Source Port` *(if present)* | Present in `GeneratedLabelledFlows.zip`; absent in `MachineLearningCSV.zip` (defaults to `0.0`). |
| `dst_port` | `float64` | `0.0` – `65535.0` | `Destination Port` | Target port number, clipped to `[0, 65535]`. |
| `failed_logins_1m` | `float64` | `>= 0.0` | *Not in raw CICIDS2017* | Windowed feature computed by `IngestionAgent` over 1-minute windows; initialized to `0.0` for flow-only CSVs. |
| `conn_count_1m` | `float64` | `>= 0.0` | *Not in raw CICIDS2017* | Windowed connection count per source per minute; initialized to `0.0` when `Source IP`/`Timestamp` are absent. |
| `unique_dst_ports_1m` | `float64` | `>= 0.0` | *Not in raw CICIDS2017* | Distinct destination ports per source per minute; initialized to `0.0` when `Source IP`/`Timestamp` are absent. |
| `error_rate_1m` | `float64` | `0.0` – `1.0` | *Not in raw CICIDS2017* | Windowed failure/RST rate per source per minute; initialized to `0.0` when `Source IP`/`Timestamp` are absent. |
| `raw_label` | `str` | 15 CICIDS2017 strings | `Label` | Cleaned/normalized original label (e.g., `BENIGN`, `DoS Hulk`, `Web Attack - Brute Force`). |
| `attack_type` | `str` | `AttackType` enum value | Derived from `Label` | Lowercase `snake_case` value from `core.shared_state.AttackType` (`normal`, `dos`, `port_scan`, `brute_force`, `malware`, `data_exfiltration`, `privilege_escalation`, `anomaly`, `unknown`). |
| `is_attack` | `int64` | `0` or `1` | Derived from `attack_type` | `0` if `attack_type == "normal"`, else `1`. |
| `has_invalid_values` | `bool` | `True` / `False` | Audit flag | `True` if the original row contained `NaN`, `±inf`, or non-sentinel negative values prior to cleaning. |

---

## 2. CICIDS2017 Raw Schema (78 Features + Label)

Column names below reflect their **cleaned** form (leading/trailing whitespace stripped; duplicate `Fwd Header Length.1` removed).

### 2.1 Flow Identification & Basic Volume

| Column | Type | Units / Domain | Description | Known Issues |
|---|---|---|---|---|
| `Destination Port` | `int64` | `0–65535` | Destination TCP/UDP port | Leading space in raw CSV |
| `Flow Duration` | `int64` | Microseconds | Total duration of the bidirectional flow | Occasional negative values (`< 0`) |
| `Total Fwd Packets` | `int64` | Count (`>= 0`) | Total packets in the forward direction | — |
| `Total Backward Packets` | `int64` | Count (`>= 0`) | Total packets in the backward direction | — |
| `Total Length of Fwd Packets` | `float64` | Bytes (`>= 0`) | Total size of packets in forward direction | — |
| `Total Length of Bwd Packets` | `float64` | Bytes (`>= 0`) | Total size of packets in backward direction | — |

### 2.2 Packet Length Statistics (Forward, Backward, Combined)

| Column | Type | Units | Description |
|---|---|---|---|
| `Fwd Packet Length Max` / `Min` / `Mean` / `Std` | `float64` | Bytes | Max, min, mean, and std dev of forward packet lengths |
| `Bwd Packet Length Max` / `Min` / `Mean` / `Std` | `float64` | Bytes | Max, min, mean, and std dev of backward packet lengths |
| `Min Packet Length` / `Max Packet Length` | `float64` | Bytes | Overall min and max packet length in the flow |
| `Packet Length Mean` / `Std` / `Variance` | `float64` | Bytes / Bytes² | Mean, std dev, and variance of all packet lengths |
| `Average Packet Size` | `float64` | Bytes | Average size of packets in the flow |
| `Avg Fwd Segment Size` / `Avg Bwd Segment Size` | `float64` | Bytes | Average observed payload size in forward/backward directions |

### 2.3 Flow Throughput & Rate Metrics

| Column | Type | Units | Description | Known Issues |
|---|---|---|---|---|
| `Flow Bytes/s` | `float64` | Bytes/sec | Flow byte rate (`total_bytes / duration`) | Contains `NaN` (~1,358 rows), `Infinity` (~1,509 rows), and negatives |
| `Flow Packets/s` | `float64` | Packets/sec | Flow packet rate (`total_packets / duration`) | Contains `Infinity` (~2,867 rows) and negatives |
| `Fwd Packets/s` | `float64` | Packets/sec | Forward packet rate | — |
| `Bwd Packets/s` | `float64` | Packets/sec | Backward packet rate | — |
| `Down/Up Ratio` | `float64` | Ratio | Download-to-upload packet ratio | — |

### 2.4 Inter-Arrival Time (IAT) Statistics

| Column | Type | Units | Description |
|---|---|---|---|
| `Flow IAT Mean` / `Std` / `Max` / `Min` | `float64` | Microseconds | Inter-arrival time statistics across all packets (`Min` can be negative) |
| `Fwd IAT Total` / `Mean` / `Std` / `Max` / `Min` | `float64` | Microseconds | Forward packet inter-arrival time statistics |
| `Bwd IAT Total` / `Mean` / `Std` / `Max` / `Min` | `float64` | Microseconds | Backward packet inter-arrival time statistics |

### 2.5 TCP Flags & Header Features

| Column | Type | Units | Description | Known Issues |
|---|---|---|---|---|
| `Fwd PSH Flags` / `Bwd PSH Flags` | `int64` | Count | Number of times PSH flag set in fwd/bwd (`Bwd PSH Flags` is constant 0) | Constant column (bwd) |
| `Fwd URG Flags` / `Bwd URG Flags` | `int64` | Count | Number of times URG flag set in fwd/bwd (`Bwd URG Flags` is constant 0) | Constant column (bwd) |
| `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count` | `int64` | Count | Counts of each TCP flag observed in the flow | — |
| `Fwd Header Length` / `Bwd Header Length` | `int64` | Bytes | Total bytes used for headers in forward/backward direction | `Fwd Header Length` duplicated in raw CSV; occasional negative values |

### 2.6 Bulk, Subflow, Window, and Active/Idle Features

| Column | Type | Units | Description | Known Issues |
|---|---|---|---|---|
| `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate` | `float64` | Bytes / Packets | Bulk transfer rate averages | All 6 columns are constant `0` in CICIDS2017 |
| `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes` | `int64` | Count / Bytes | Average packets and bytes in forward/backward subflows | — |
| `Init_Win_bytes_forward`, `Init_Win_bytes_backward` | `int64` | Bytes | Initial TCP window size (`-1` = sentinel when no TCP window observed) | `-1` is valid sentinel; do not treat as error |
| `act_data_pkt_fwd` | `int64` | Count | Forward packets with at least 1 byte of TCP data payload | — |
| `min_seg_size_forward` | `int64` | Bytes | Minimum segment size observed in forward direction | Occasional negative values |
| `Active Mean` / `Std` / `Max` / `Min` | `float64` | Microseconds | Time flow remained active before becoming idle | — |
| `Idle Mean` / `Std` / `Max` / `Min` | `float64` | Microseconds | Time flow remained idle before becoming active | — |

### 2.7 Target Label

| Column | Type | Description | Known Issues |
|---|---|---|---|
| `Label` | `str` | Ground-truth traffic class (`BENIGN` or one of 14 attack names) | Leading space in header (`" Label"`); Windows-1252 dash in `Web Attack` labels |

### 2.8 Optional Metadata Columns (Present in `GeneratedLabelledFlows.zip` Only)

When using `GeneratedLabelledFlows.zip` instead of `MachineLearningCSV.zip`, 6 extra flow-identifying columns appear and are preserved automatically by `prepare_dataset.py` if present:
* `Flow ID` (`str`), `Source IP` (`str`), `Source Port` (`int64`), `Destination IP` (`str`), `Protocol` (`int64` — 6=TCP, 17=UDP, 0=HOPOPT), `Timestamp` (`str`).
