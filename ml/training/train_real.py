"""Train the real-data detector on CICIDS2017 and build the two real demo files.

    python -m ml.training.train_real --days FOLDER_OF_PARQUET --friday FRIDAY_DDOS_WITH_IPS.csv

FOLDER_OF_PARQUET: the eight "*-no-metadata.parquet" CICIDS2017 files (all five capture days).
The friday CSV (with IP addresses) supplies the demo window; identical flows are removed from training.
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from ml.flow_model import FEATURES, REAL_MODEL_PATH

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "data" / "samples"
# parquet column name -> CICIDS2017 MachineLearningCSV name
RENAME = {"Fwd Packets Length Total": "Total Length of Fwd Packets",
          "Bwd Packets Length Total": "Total Length of Bwd Packets",
          "Packet Length Min": "Min Packet Length", "Packet Length Max": "Max Packet Length"}


def attack_type(label: str) -> str:
    label = label.lower()
    if label == "benign":
        return "normal"
    if label.startswith("dos") or label == "ddos":
        return "dos"
    if label == "portscan":
        return "port_scan"
    if "patator" in label or ("web attack" in label and "brute" in label):
        return "brute_force"
    if label == "bot":
        return "malware"
    if label == "heartbleed":
        return "data_exfiltration"
    if label == "infiltration":
        return "privilege_escalation"
    return "anomaly"  # web XSS / SQL injection


def matrix(df: pd.DataFrame) -> np.ndarray:
    """Same order and units as ml.flow_model.vector()."""
    out = pd.DataFrame(index=df.index)
    out["protocol"] = df["Protocol"]
    out["duration"] = df["Flow Duration"].clip(lower=0) / 1_000_000.0
    out["bytes_out"] = df["Total Length of Fwd Packets"].clip(lower=0).round()
    out["bytes_in"] = df["Total Length of Bwd Packets"].clip(lower=0).round()
    for name in FEATURES[4:]:
        out[name] = df[name]
    values = out[list(FEATURES)].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    values = values.where(values.abs() < 1e15, 0)
    return values.to_numpy(np.float32)


def key(m: np.ndarray) -> pd.Series:
    frame = pd.DataFrame(m[:, :4 + 2])  # protocol, duration, bytes, packet counts identify a flow
    return pd.util.hash_pandas_object(frame, index=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--days", type=Path, required=True)
    parser.add_argument("--friday", type=Path, required=True)
    args = parser.parse_args()

    friday = pd.read_csv(args.friday, encoding="latin-1", low_memory=False)
    friday.columns = [c.strip() for c in friday.columns]
    # A real contiguous slice of the capture around the start of the DDoS attack.
    first_attack = int(np.flatnonzero(friday["Label"].to_numpy() == "DDoS")[0])
    start = max(0, first_attack - 350)
    demo = friday.iloc[start:start + 700].copy()

    frames = [pd.read_parquet(f) for f in sorted(args.days.glob("*.parquet"))]
    if not frames:
        raise SystemExit(f"no parquet files in {args.days}")
    data = pd.concat(frames, ignore_index=True).rename(columns=RENAME)
    data["Label"] = data["Label"].astype(str)
    x, labels = matrix(data), data["Label"].to_numpy()

    # Never train on flows that appear in the demo window.
    keep = ~key(x).isin(set(key(matrix(demo)))).to_numpy()
    # Duplicates must not sit on both sides of the split.
    unique = ~pd.DataFrame(x).assign(label=labels).duplicated().to_numpy()
    index = np.flatnonzero(keep & unique)
    rng = np.random.default_rng(42)
    types = np.array([attack_type(v) for v in labels[index]])
    train_idx, test_idx = train_test_split(index, test_size=0.2, random_state=42, stratify=labels[index])

    capped = []
    for label in np.unique(labels[train_idx]):
        rows = train_idx[labels[train_idx] == label]
        limit = 120_000 if label.lower() == "benign" else 25_000
        capped.append(rng.choice(rows, min(limit, len(rows)), replace=False))
    capped = np.concatenate(capped)
    y_train = np.array([attack_type(v) for v in labels[capped]])
    print(f"unique real flows: {len(index):,}  train: {len(capped):,}  test: {len(test_idx):,}")

    model = RandomForestClassifier(n_estimators=60, max_depth=24, min_samples_leaf=3,
                                   class_weight="balanced_subsample", n_jobs=-1, random_state=42)
    model.fit(x[capped], y_train)
    model.n_jobs = 1

    y_test = np.array([attack_type(v) for v in labels[test_idx]])
    proba = model.predict_proba(x[test_idx])
    classes = list(model.classes_)
    attack_p = 1 - proba[:, classes.index("normal")]
    threshold = 0.5
    predicted = proba.copy()
    predicted[:, classes.index("normal")] = -1
    predicted = np.where(attack_p >= threshold, np.array(classes)[predicted.argmax(1)], "normal")

    truth, flagged = y_test != "normal", attack_p >= threshold
    metrics = {
        "data": "CICIDS2017 (real captured traffic, 5 days)",
        "unique_flows": int(len(index)), "train_rows": int(len(capped)), "test_rows": int(len(test_idx)),
        "attack_threshold": threshold,
        "attacks_caught": round(float(flagged[truth].mean()), 4),
        "false_alarm_rate": round(float(flagged[~truth].mean()), 4),
        "per_class": classification_report(y_test, predicted, output_dict=True, zero_division=0),
        "confusion": {"labels": classes, "matrix": confusion_matrix(y_test, predicted, labels=classes).tolist()},
    }
    print(classification_report(y_test, predicted, digits=3, zero_division=0))
    print("caught", metrics["attacks_caught"], "false alarms", metrics["false_alarm_rate"])

    normal_rows = x[capped][y_train == "normal"]
    spread = np.maximum(np.percentile(normal_rows, 75, axis=0) - np.percentile(normal_rows, 25, axis=0), 1.0)
    joblib.dump({"classifier": model, "attack_threshold": threshold, "model_name": "cicids2017_random_forest",
                 "normal_median": np.median(normal_rows, axis=0), "spread": spread, "metrics": metrics},
                REAL_MODEL_PATH, compress=3)
    (ROOT / "ml" / "evaluation" / "metrics_real.json").write_text(json.dumps(metrics, indent=1))

    demo.to_csv(SAMPLES / "cicids2017_real_ddos.csv", index=False)
    # Second demo: real flows from the held-out test set covering every attack family.
    picks = []
    for label in np.unique(labels[test_idx]):
        rows = test_idx[labels[test_idx] == label]
        limit = 700 if label.lower() == "benign" else 60
        picks.append(rng.choice(rows, min(limit, len(rows)), replace=False))
    picks = rng.permutation(np.concatenate(picks))
    data.iloc[picks].to_csv(SAMPLES / "cicids2017_real_mixed.csv", index=False)


if __name__ == "__main__":
    main()
