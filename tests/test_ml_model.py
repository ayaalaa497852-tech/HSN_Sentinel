"""tests/test_ml_model.py -- Person 5 (ML Model Developer).

Trains a small model on synthetic data in a temp folder (does not touch ml/models/), then checks
saving/loading, the contract error codes, prediction format and the metrics helpers.

    python -m pytest tests/test_ml_model.py
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import joblib

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import DEFAULT_FEATURE_COLUMNS  # noqa: E402
from core.shared_state import AgentName, AttackType, make_mock_state  # noqa: E402
from ml.sentinel_model import ModelError, SentinelModel  # noqa: E402
from ml.training.evaluate import binary_metrics, evaluate_predictions  # noqa: E402
from ml.training.train import load_dataset, predict_with_threshold, synthetic_dataset, train  # noqa: E402

SAMPLE_CSV = _ROOT / "data" / "samples" / "cicids2017_sample.csv"


class TrainedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.model_path = tmp / "detector.joblib"
        df, info = synthetic_dataset(rows_per_attack=40, benign_rows=400, seed=7)
        cls.summary = train(df, info, cls.model_path, tmp / "eval", tmp / "model_report.md",
                            seed=7, n_estimators=40, n_jobs=1, synthetic=True)
        cls.model = SentinelModel.load(cls.model_path)
        cls.tmpdir = tmp

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_artifacts_written(self):
        for name in ("eval/metrics.json", "eval/confusion_matrix.png", "eval/confusion_matrix_binary.png",
                     "model_report.md"):
            self.assertTrue((self.tmpdir / name).exists(), name)
        metrics = json.loads((self.tmpdir / "eval/metrics.json").read_text())
        self.assertIn("rf_balanced", metrics["comparison"])
        self.assertIn("isolation_forest", metrics["comparison"])

    def test_feature_columns_follow_contract(self):
        self.assertEqual(self.model.feature_columns, list(DEFAULT_FEATURE_COLUMNS))

    def test_predict_mock_events(self):
        state = make_mock_state(up_to=AgentName.DETECTION)
        preds = self.model.predict_events(state.events)
        self.assertEqual(len(preds), len(state.events))
        valid = {a.value for a in AttackType}
        for p in preds:
            self.assertIn(p.attack_type, valid)
            self.assertIsInstance(p.is_attack, bool)
            self.assertTrue(0.0 <= p.confidence <= 1.0)
            self.assertTrue(0.0 <= p.anomaly_score <= 1.0)
            self.assertEqual(p.is_attack, p.attack_type != "normal")
            self.assertTrue(all(k in DEFAULT_FEATURE_COLUMNS for k in p.explanation))
            json.dumps(p.to_dict())   # JSON safe (needed for SharedState.metadata / DB)

    def test_predict_is_deterministic_and_order_preserving(self):
        df, _ = load_dataset(SAMPLE_CSV)
        a = [p.to_dict() for p in self.model.predict_frame(df)]
        b = [p.to_dict() for p in self.model.predict_frame(df.iloc[::-1])][::-1]
        self.assertEqual(a, b)

    def test_empty_input(self):
        self.assertEqual(self.model.predict_events([]), [])

    def test_model_catches_most_attacks(self):
        self.assertGreaterEqual(self.summary["test_metrics"]["binary"]["recall"], 0.8)

    def test_missing_model(self):
        with self.assertRaises(ModelError) as ctx:
            SentinelModel.load(self.tmpdir / "nope.joblib")
        self.assertEqual(ctx.exception.code, "model_not_found")

    def test_corrupt_model(self):
        bad = self.tmpdir / "bad.joblib"
        bad.write_bytes(b"not a model")
        with self.assertRaises(ModelError) as ctx:
            SentinelModel.load(bad)
        self.assertEqual(ctx.exception.code, "model_load_failed")

    def test_feature_mismatch(self):
        with self.assertRaises(ModelError) as ctx:
            SentinelModel.load(self.model_path, expected_feature_columns=["duration", "bytes_in"])
        self.assertEqual(ctx.exception.code, "feature_mismatch")
        bundle = joblib.load(self.model_path)
        bundle["model_input_columns"] = ["x"]
        other = self.tmpdir / "mismatch.joblib"
        joblib.dump(bundle, other)
        with self.assertRaises(ModelError) as ctx:
            SentinelModel.load(other)
        self.assertEqual(ctx.exception.code, "feature_mismatch")


class MetricTests(unittest.TestCase):
    def test_binary_metrics(self):
        m = binary_metrics([1, 1, 1, 0, 0], [1, 0, 1, 0, 1])
        self.assertEqual((m["tp"], m["fn"], m["fp"], m["tn"]), (2, 1, 1, 1))
        self.assertAlmostEqual(m["false_negative_rate"], 0.3333, places=3)

    def test_multiclass(self):
        m = evaluate_predictions(["normal", "dos", "dos", "port_scan"], ["normal", "dos", "normal", "port_scan"])
        self.assertEqual(m["multiclass"]["per_class"]["dos"]["recall"], 0.5)
        self.assertEqual(m["binary"]["fn"], 1)

    def test_threshold_rule(self):
        import numpy as np
        proba = np.array([[0.7, 0.2, 0.1], [0.4, 0.1, 0.5]])
        classes = ["normal", "dos", "port_scan"]
        self.assertEqual(predict_with_threshold(proba, classes, 0.5), ["normal", "port_scan"])
        self.assertEqual(predict_with_threshold(proba, classes, 0.25), ["dos", "port_scan"])

    def test_load_dataset_maps_raw_labels(self):
        df, info = load_dataset(SAMPLE_CSV)
        self.assertEqual(info["rows_loaded"], 150)
        self.assertTrue(set(df["attack_type"]) <= {a.value for a in AttackType})
        self.assertEqual(list(df.columns[:9]), list(DEFAULT_FEATURE_COLUMNS))


if __name__ == "__main__":
    unittest.main()
