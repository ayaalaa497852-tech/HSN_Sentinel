"""HSN Sentinel detector trained on real CICIDS2017 traffic.

It has the same predict_events() interface as ml.sentinel_model.SentinelModel, but reads the richer
CICFlowMeter statistics that the Monitor agent keeps in `event.attributes`. Files that lack those
statistics are scored by the original (synthetic-data) model instead, and the run says so.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from ml.sentinel_model import Prediction, SentinelModel

REAL_MODEL_PATH = Path(__file__).resolve().parent / "models" / "cicids2017_flow.joblib"

# Statistics read from event.attributes (CICIDS2017 MachineLearningCSV names).
ATTRIBUTE_FEATURES = (
    "Total Fwd Packets", "Total Backward Packets", "Flow Bytes/s", "Flow Packets/s",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count",
)
FEATURES = ("protocol", "duration", "bytes_out", "bytes_in") + ATTRIBUTE_FEATURES
_PROTOCOLS = {"tcp": 6.0, "udp": 17.0, "icmp": 1.0, "hopopt": 0.0}


def _number(value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    return number if np.isfinite(number) and abs(number) < 1e15 else 0.0


def has_flow_statistics(event) -> bool:
    """True when the file carried enough CICFlowMeter columns for the real-data model."""
    return sum(name in event.attributes for name in ATTRIBUTE_FEATURES) >= 18


def vector(event) -> list:
    return [_PROTOCOLS.get(event.protocol, 0.0), _number(event.duration), _number(event.bytes_out),
            _number(event.bytes_in)] + [_number(event.attributes.get(n)) for n in ATTRIBUTE_FEATURES]


class HybridModel:
    """Real-data model when the file supports it, the original model otherwise."""

    def __init__(self, fallback_path, feature_columns, real_path=REAL_MODEL_PATH):
        self.fallback = SentinelModel.load(fallback_path, expected_feature_columns=feature_columns)
        self.bundle = joblib.load(real_path)
        self.feature_columns = list(feature_columns)
        self.model_name = self.fallback.model_name
        self.model_version = self.fallback.model_version
        self.used = None

    def info(self):
        if self.used == "real":
            return {"model_name": self.model_name, "model_version": self.model_version,
                    "attack_threshold": self.bundle["attack_threshold"]}
        return self.fallback.info()

    def predict_events(self, events):
        events = list(events)
        if not events or sum(map(has_flow_statistics, events)) < len(events) * 0.9:
            self.used, self.model_name = "basic", self.fallback.model_name
            return self.fallback.predict_events(events)
        self.used, self.model_name = "real", self.bundle["model_name"]
        classifier, classes = self.bundle["classifier"], list(self.bundle["classifier"].classes_)
        matrix = np.asarray([vector(e) for e in events], dtype=np.float32)
        probabilities = classifier.predict_proba(matrix)
        normal = classes.index("normal")
        importance = classifier.feature_importances_
        spread = self.bundle["spread"]
        results = []
        for row, p in zip(matrix, probabilities):
            attack_probability = float(1.0 - p[normal])
            is_attack = attack_probability >= self.bundle["attack_threshold"]
            others = [(p[i], classes[i]) for i in range(len(classes)) if i != normal]
            # How far each value sits from typical normal traffic, weighted by model importance.
            weight = importance * np.minimum(np.abs(row - self.bundle["normal_median"]) / spread, 10.0)
            total = float(weight.sum()) or 1.0
            top = np.argsort(weight)[::-1][:5]
            results.append(Prediction(
                attack_type=max(others)[1] if is_attack else "normal", is_attack=bool(is_attack),
                confidence=attack_probability if is_attack else float(p[normal]),
                attack_probability=attack_probability,
                class_probabilities={c: float(v) for c, v in zip(classes, p)},
                explanation={FEATURES[i]: float(weight[i] / total) for i in top if weight[i] > 0}))
        return results
