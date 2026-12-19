# CICIDS2017 Dataset Documentation — Sentinel AI

**Owner:** Person 2 (Cybersecurity Dataset Engineer) · **Schema Alignment:** Sentinel AI `v1.0.0` (`config.py`, `core/shared_state.py`)

---

## 1. Overview & Provenance

**CICIDS2017** (Canadian Institute for Cybersecurity Intrusion Detection System 2017) is a benchmark network intrusion detection dataset captured over five consecutive working days (**Monday, July 3 – Friday, July 7, 2017**) on a realistic testbed network containing both an Attack-Network (outsiders) and a Victim-Network (12 machines running Windows, Ubuntu, and macOS). Traffic was captured via a mirror port and converted into bidirectional flow records using **CICFlowMeter**.

* **Official Source:** [Canadian Institute for Cybersecurity — Intrusion Detection Evaluation Dataset (CIC-IDS2017)](https://www.unb.ca/cic/datasets/ids-2017.html), University of New Brunswick (UNB).
* **Distribution Formats:** Full packet captures (`PCAP`), labeled network flows (`GeneratedLabelledFlows.zip`), and ML-ready CSVs (`MachineLearningCSV.zip`, 8 CSV files).
* **License & Terms of Use:** Publicly available for academic and cybersecurity research per the [UNB CIC-IDS2017 license notice](https://www.unb.ca/cic/datasets/ids-2017.html). Any published or redistributed work using CICIDS2017 must cite the original paper:
  > Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* 4th International Conference on Information Systems Security and Privacy (ICISSP 2018).

---

## 2. Dataset Characteristics & Daily Files

The standard `MachineLearningCSV.zip` archive consists of **8 CSV files** totaling **2,830,743 network flow records** and **79 columns** (78 numeric flow features + 1 `Label` column), as documented across [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) and benchmark analyses ([CICIDS2017 Traffic Analysis](https://www.pcboss.me/projects/network-intrusion-detection/), [ResearchGate CICIDS2017 Distribution](https://www.researchgate.net/figure/CICIDS2017-data-set-type-distribution_tbl1_383887716)):

| Day | CSV File (`MachineLearningCSV`) | Activity Summary |
|---|---|---|
| Monday | `Monday-WorkingHours.pcap_ISCX.csv` | Normal (Benign) traffic only |
| Tuesday | `Tuesday-WorkingHours.pcap_ISCX.csv` | Benign + FTP-Patator, SSH-Patator (Brute Force) |
| Wednesday | `Wednesday-WorkingHours.pcap_ISCX.csv` | Benign + DoS slowloris, DoS Slowhttptest, DoS Hulk, DoS GoldenEye, Heartbleed |
| Thursday (AM) | `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | Benign + Web Attack (Brute Force, XSS, SQL Injection) |
| Thursday (PM) | `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | Benign + Infiltration |
| Friday (AM) | `Friday-WorkingHours-Morning.pcap_ISCX.csv` | Benign + Botnet ARES |
| Friday (PM 1) | `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | Benign + PortScan |
| Friday (PM 2) | `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | Benign + DDoS LOIT |

* **Class Split:** `2,273,097` Benign flows (**80.3%**) vs. `557,646` Attack flows (**19.7%**).
* **Protocols Covered:** HTTP, HTTPS, FTP, SSH, and email protocols over TCP/UDP/ICMP.
* **Network Topology:** Victim network (`192.168.10.x` / public `205.174.165.66`, `.68`) and Attacker network (`205.174.165.69`, `.70`, `.71`, `.73`).

---

## 3. Attack Categories & Sentinel AI Mapping

CICIDS2017 contains **15 classes** (1 benign + 14 attack labels) with severe class imbalance ([CICIDS2017 Traffic Analysis](https://www.pcboss.me/projects/network-intrusion-detection/)). Every raw CICIDS2017 label maps deterministically to Sentinel AI's frozen `AttackType` enum in `core/shared_state.py`:

| Raw CICIDS2017 Label | Raw Flow Count | Share of Total | Sentinel AI `AttackType` | Notes |
|---|---:|---:|---|---|
| `BENIGN` | 2,273,097 | 80.30% | `normal` | Excluded from `Detection` emissions per contract |
| `DoS Hulk` | 231,073 | 8.16% | `dos` | High-volume HTTP flood |
| `PortScan` | 158,930 | 5.61% | `port_scan` | Reconnaissance / port sweep |
| `DDoS` | 128,027 | 4.52% | `dos` | Distributed denial-of-service (LOIT) |
| `DoS GoldenEye` | 10,293 | 0.36% | `dos` | HTTP DoS tool |
| `FTP-Patator` | 7,938 | 0.28% | `brute_force` | FTP credential brute force |
| `SSH-Patator` | 5,897 | 0.21% | `brute_force` | SSH credential brute force |
| `DoS slowloris` | 5,796 | 0.20% | `dos` | Slow HTTP header DoS |
| `DoS Slowhttptest` | 5,499 | 0.19% | `dos` | Slow HTTP body/read DoS |
| `Bot` | 1,966 | 0.07% | `malware` | ARES botnet C2 activity |
| `Web Attack - Brute Force` | 1,507 | 0.05% | `brute_force` | Web login brute force (note encoding quirk below) |
| `Web Attack - XSS` | 652 | 0.02% | `anomaly` | Cross-site scripting; no dedicated enum value in v1.0.0 |
| `Infiltration` | 36 | 0.001% | `privilege_escalation` | Post-exploitation / internal infiltration (rare class) |
| `Web Attack - Sql Injection` | 21 | <0.001% | `anomaly` | SQLi; no dedicated enum value in v1.0.0 (rare class) |
| `Heartbleed` | 11 | <0.001% | `data_exfiltration` | OpenSSL memory disclosure (rare class) |

> **Mapping Note:** Sentinel AI `core/shared_state.py` (`v1.0.0`) freezes `AttackType` to `{normal, dos, port_scan, brute_force, malware, data_exfiltration, privilege_escalation, phishing, anomaly, unknown}`. `Web Attack - XSS` and `Web Attack - Sql Injection` are mapped to `anomaly` (while preserving `raw_label` verbatim) so no ACR is required for v1.0.0. If the team later needs a `web_attack` enum member, submit an ACR per `docs/architecture.md` section 10.

---

## 4. Known Data Quality Issues & Handling Policy

Raw CICIDS2017 CSV files contain well-documented anomalies that break naive ML pipelines. `data/prepare_dataset.py` detects, logs, and handles every issue transparently in `preparation_report.json` — **it never silently drops important records**.

1. **Leading & Trailing Whitespace in Column Names**
   * *Issue:* Almost all column headers in `MachineLearningCSV` include leading spaces (e.g., `" Destination Port"`, `" Label"`).
   * *Handling:* Strip leading/trailing whitespace and collapse internal double spaces.
2. **Duplicate Column (`Fwd Header Length`)**
   * *Issue:* Raw CSVs contain `Fwd Header Length` twice; pandas reads the second as `Fwd Header Length.1`.
   * *Handling:* Verify whether the duplicate column is identical, drop the redundant duplicate, and record it in the audit report.
3. **Character Encoding Mojibake in Web Attack Labels**
   * *Issue:* `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` encodes the dash in `Web Attack – Brute Force` using Windows-1252 (`0x96`), which renders as `\ufffd` (``) under UTF-8.
   * *Handling:* Read with UTF-8 fallback to `cp1252`/`latin-1` and normalize dashes to standard ASCII `" - "`.
4. **Missing (`NaN`) Values**
   * *Issue:* `Flow Bytes/s` contains `NaN` values (~1,358 rows in the full dataset, mostly where `Flow Duration == 0`).
   * *Handling:* Default policy (`--nan-policy impute_median`) flags affected rows (`has_invalid_values=True`), imputes numeric `NaN` with the column median, and logs exact counts per column and per attack class. Optional `--nan-policy drop` is available only when explicitly requested and still logs exact per-class drop counts.
5. **Infinite (`+inf`, `-inf`) Values**
   * *Issue:* `Flow Bytes/s` and `Flow Packets/s` contain `Infinity` (~1,509 rows in the full dataset) due to zero-duration flows.
   * *Handling:* Default policy (`--inf-policy replace_nan`) converts `±inf` to `NaN` (handled by the NaN policy above) and logs exact per-column and per-class counts. Optional `--inf-policy cap` caps `±inf` at the 99.9th finite percentile.
6. **Physically Impossible Negative Values**
   * *Issue:* Columns such as `Flow Duration`, `Flow Bytes/s`, `Flow Packets/s`, `Fwd Header Length`, `Bwd Header Length`, and `Flow IAT Min` occasionally contain negative values caused by CICFlowMeter timestamp wraparound or header-length bugs. (Note: `-1` in `Init_Win_bytes_forward` / `Init_Win_bytes_backward` is a valid CICFlowMeter sentinel meaning no TCP window observed.)
   * *Handling:* Flag non-sentinel negative values, clip them to `0.0` (configurable via `--clip-negatives`), and record counts in the audit report.
7. **Exact Duplicate Rows & Constant Columns**
   * *Issue:* The full 8-file dataset contains ~308,381 exact duplicate rows and 8 zero-variance columns (`Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`).
   * *Handling:* Both are **detected and reported** in `preparation_report.json` by default without silent deletion. Callers may opt into `--deduplicate` or `--drop-constant-cols` explicitly.
8. **Severe Class Imbalance**
   * *Issue:* Rare classes (`Heartbleed`: 11, `Web Attack - Sql Injection`: 21, `Infiltration`: 36) represent `<0.002%` of traffic.
   * *Handling:* Stratified sampling in `prepare_dataset.py` enforces `min_per_class` preservation so rare attack classes are never wiped out during downsampling.

---

## 5. Development Sample Dataset

Because the full CICIDS2017 archive is several gigabytes, this module provides a lightweight, realistic sample at **`data/samples/cicids2017_sample.csv`** (aligned with `config.paths.sample_data_dir = "data/samples"`).

* **Contents:** 150 labeled flows covering `BENIGN` and all 14 CICIDS2017 attack categories, with all canonical CICIDS2017 columns + Sentinel AI mapped columns ready for testing.
* **Use Cases:** Unit testing `prepare_dataset.py`, developing `IngestionAgent`, and smoke-testing `DetectionAgent` without downloading the full UNB archive.
* **Important Limitation:** The bundled sample is **synthetic development/testing data** modeled after CICIDS2017 schemas and value distributions. It must **not** be used to train production ML models; download the official files from [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) and run `data/prepare_dataset.py` on them for real training.

## Demo scenario

`data/samples/demo_scenario.csv` is SYNTHETIC (built by `data/make_demo_scenario.py`): invented IPs, times, users and hosts on flow values copied from the development sample. It is for demonstrating the workflow, not for measuring accuracy. Real CICIDS2017 files have no user or host columns.
