"""
tests/test_detection_agent.py -- Unit tests for Person 6 (Detection agent).

Run:  SENTINEL_ENV=testing python -m unittest tests/test_detection_agent.py      (or pytest)

Most tests use MockModel (no ml/ package, no scikit-learn, no model file needed). Tests marked
"real model" are skipped automatically when ml/models/detector.joblib or the ml package is absent.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import DEFAULT_FEATURE_COLUMNS, load_config
from core.shared_state import (
    AgentName, AgentStatus, AttackType, Detection, ErrorCode, LogEvent, Severity, SharedState,
    make_mock_state,
)
from agents.detection_agent import (
    ALERTS_KEY, SUMMARY_KEY, AlertGenerator, DetectionAgent, MockModel,
)

COLS = list(DEFAULT_FEATURE_COLUMNS)
MODEL_FILE = _ROOT / "ml" / "models" / "detector.joblib"
try:
    import ml.sentinel_model  # noqa: F401
    HAS_ML = True
except Exception:  # noqa: BLE001
    HAS_ML = False
HAS_REAL_MODEL = HAS_ML and MODEL_FILE.is_file()


def cfg(**detection):
    """Fresh testing config; `detection` overrides the detection section."""
    return load_config(overrides={"env": "testing", "detection": detection} if detection else {"env": "testing"})


def event(eid: str, ts: str = "2026-11-19T10:00:00+00:00", **features) -> LogEvent:
    feats = {c: 0.0 for c in COLS}
    feats.update(features)
    return LogEvent(timestamp=ts, source="test", event_id=eid, src_ip="203.0.113.50", dst_ip="10.0.0.5",
                    dst_port=22, protocol="tcp", features=feats)


def state_with(events) -> SharedState:
    st = make_mock_state(up_to=AgentName.DETECTION)
    st.events = list(events)
    return st


class TestOutputSchemaAndContract(unittest.TestCase):
    def setUp(self) -> None:
        self.state = make_mock_state(up_to=AgentName.DETECTION)
        self.agent = DetectionAgent(model=MockModel(), now_fn=lambda: "2026-11-19T10:05:00+00:00")
        self.agent.run(self.state)

    def test_run_is_success_and_stage_advances(self) -> None:
        self.assertEqual(self.state.run_log[-1].status, AgentStatus.SUCCESS)
        self.assertEqual(self.state.run_log[-1].agent, AgentName.DETECTION)

    def test_detections_match_the_detection_schema_exactly(self) -> None:
        self.assertGreater(len(self.state.detections), 0)
        schema_fields = {f.name for f in dataclasses.fields(Detection)}
        for d in self.state.detections:
            self.assertIsInstance(d, Detection)
            self.assertEqual(set(d.to_dict()), schema_fields)                 # no extra / missing keys
            self.assertEqual(Detection.from_dict(d.to_dict()).to_dict(), d.to_dict())   # round-trips
            self.assertTrue(d.detection_id.startswith("det-") and len(d.detection_id) == 16)
            self.assertNotEqual(d.attack_type, AttackType.NORMAL)
            self.assertTrue(0.0 <= d.confidence <= 1.0)
            self.assertGreaterEqual(d.confidence, self.agent.config.detection.confidence_threshold)
            self.assertEqual(d.model_version, self.agent.config.detection.model_version)
            self.assertTrue(d.model_name)

    def test_invariant_i3_event_ids_exist(self) -> None:
        known = {e.event_id for e in self.state.events}
        for d in self.state.detections:
            self.assertTrue(d.event_ids and set(d.event_ids) <= known)

    def test_benign_events_are_not_emitted(self) -> None:
        emitted = {i for d in self.state.detections for i in d.event_ids}
        self.assertNotIn("evt-0001", emitted)          # failed_logins_1m == 1 -> normal under MockModel

    def test_upstream_data_is_not_modified(self) -> None:
        before = make_mock_state(up_to=AgentName.DETECTION)
        self.assertEqual([e.to_dict() for e in before.events], [e.to_dict() for e in self.state.events])

    def test_state_json_roundtrip_with_metadata(self) -> None:           # invariant I10
        again = SharedState.from_json(self.state.to_json())
        self.assertEqual(again.to_dict(), self.state.to_dict())

    def test_deterministic_for_same_input(self) -> None:
        other = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent(model=MockModel(), now_fn=lambda: "2026-11-19T10:05:00+00:00").run(other)
        self.assertEqual([d.to_dict() for d in other.detections], [d.to_dict() for d in self.state.detections])
        self.assertEqual(other.metadata[ALERTS_KEY], self.state.metadata[ALERTS_KEY])

    def test_output_order_is_timestamp_then_detection_id(self) -> None:
        evs = [event("evt-b", "2026-11-19T10:00:09+00:00", failed_logins_1m=9),
               event("evt-a", "2026-11-19T10:00:01+00:00", failed_logins_1m=9),
               event("evt-c", "2026-11-19T10:00:05+00:00", failed_logins_1m=9)]
        st = state_with(evs)
        DetectionAgent(model=MockModel()).run(st)
        self.assertEqual([d.event_ids[0] for d in st.detections], ["evt-a", "evt-c", "evt-b"])


class TestThresholdAndClassification(unittest.TestCase):
    def _run(self, conf: float, threshold: float, attack: str = "dos"):
        ev = event("evt-x")
        st = state_with([ev])
        agent = DetectionAgent(config=cfg(confidence_threshold=threshold),
                               model=MockModel(overrides={"evt-x": (attack, conf)}))
        agent.run(st)
        return st

    def test_boundary_is_inclusive(self) -> None:
        self.assertEqual(len(self._run(0.5, 0.5).detections), 1)       # confidence == threshold -> emitted
        self.assertEqual(len(self._run(0.4999, 0.5).detections), 0)    # just below -> not emitted
        self.assertEqual(self._run(0.4999, 0.5).metadata[SUMMARY_KEY]["below_confidence_threshold"], 1)

    def test_threshold_comes_from_config(self) -> None:
        self.assertEqual(len(self._run(0.3, 0.2).detections), 1)
        self.assertEqual(len(self._run(0.3, 0.9).detections), 0)

    def test_unknown_label_becomes_anomaly(self) -> None:
        st = self._run(0.9, 0.5, attack="something_new")
        self.assertEqual(st.detections[0].attack_type, AttackType.ANOMALY)

    def test_normal_label_is_never_emitted_even_if_flagged(self) -> None:
        st = self._run(0.99, 0.5, attack="normal")
        self.assertEqual(st.detections, [])

    def test_contradictory_prediction_is_not_emitted_and_is_counted(self) -> None:
        """A model that says is_attack=True but attack_type='normal' must never produce a Detection."""
        from agents.detection_agent import MockPrediction

        class Contradictory:
            model_name = "contradictory"

            def predict_events(self, events, top_k=5):
                return [MockPrediction("normal", True, 0.99, 0.99) for _ in events]

        st = state_with([event("evt-x"), event("evt-y")])
        DetectionAgent(model=Contradictory()).run(st)
        self.assertEqual(st.detections, [])
        self.assertEqual(st.metadata[SUMMARY_KEY]["inconsistent_predictions"], 2)

    def test_non_finite_or_out_of_range_scores_are_sanitised(self) -> None:
        from agents.detection_agent import MockPrediction

        class Weird:
            model_name = "weird"

            def predict_events(self, events, top_k=5):
                return [MockPrediction("dos", True, 7.5, 1.0, anomaly_score=float("nan"),
                                       explanation={"duration": float("inf"), "bytes_in": 0.4})
                        for _ in events]

        st = state_with([event("evt-x")])
        DetectionAgent(model=Weird()).run(st)
        d = st.detections[0]
        self.assertEqual(d.confidence, 1.0)            # clamped into [0, 1]
        self.assertEqual(d.anomaly_score, 0.0)         # NaN -> 0.0
        self.assertEqual(d.explanation, {"bytes_in": 0.4})
        json.dumps(st.to_dict())

    def test_all_attack_types_are_valid_members(self) -> None:
        for a in AttackType:
            if a is AttackType.NORMAL:
                continue
            self.assertEqual(self._run(0.9, 0.5, attack=a.value).detections[0].attack_type, a)

    def test_mock_model_classifies_by_feature(self) -> None:
        evs = [event("e1", failed_logins_1m=9), event("e2", unique_dst_ports_1m=50),
               event("e3", conn_count_1m=500), event("e4", bytes_out=5_000_000.0), event("e5")]
        st = state_with(evs)
        DetectionAgent(model=MockModel()).run(st)
        got = {d.event_ids[0]: d.attack_type.value for d in st.detections}
        self.assertEqual(got, {"e1": "brute_force", "e2": "port_scan", "e3": "dos", "e4": "data_exfiltration"})


class TestErrorPaths(unittest.TestCase):
    def test_empty_events_is_skipped_not_error(self) -> None:
        st = state_with([])
        DetectionAgent(model=MockModel()).run(st)
        self.assertEqual(st.detections, [])
        self.assertEqual(st.run_log[-1].status, AgentStatus.SKIPPED)
        self.assertEqual(st.errors, [])
        self.assertEqual(st.metadata[ALERTS_KEY], [])

    def test_empty_events_does_not_even_load_the_model(self) -> None:
        st = state_with([])
        c = load_config(overrides={"env": "testing", "paths": {"models_dir": "/nonexistent/dir"}})
        DetectionAgent(config=c).run(st)
        self.assertEqual(st.run_log[-1].status, AgentStatus.SKIPPED)

    @unittest.skipUnless(HAS_ML, "ml package not available")
    def test_model_file_missing_is_model_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            c = load_config(overrides={"env": "testing", "paths": {"models_dir": tmp}})
            st = state_with([event("e1", failed_logins_1m=9)])
            DetectionAgent(config=c).run(st)
            self.assertEqual(st.run_log[-1].status, AgentStatus.FAILED)
            self.assertEqual(st.errors[-1].code, ErrorCode.MODEL_NOT_FOUND)
            self.assertEqual(st.detections, [])

    @unittest.skipUnless(HAS_ML, "ml package not available")
    def test_corrupt_model_is_model_load_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "detector.joblib").write_bytes(b"this is not a model")
            c = load_config(overrides={"env": "testing", "paths": {"models_dir": tmp}})
            st = state_with([event("e1")])
            DetectionAgent(config=c).run(st)
            self.assertEqual(st.run_log[-1].status, AgentStatus.FAILED)
            self.assertEqual(st.errors[-1].code, ErrorCode.MODEL_LOAD_FAILED)

    def test_injected_model_with_other_columns_is_feature_mismatch(self) -> None:
        st = state_with([event("e1")])
        DetectionAgent(model=MockModel(feature_columns=["duration", "bytes_in"])).run(st)
        self.assertEqual(st.run_log[-1].status, AgentStatus.FAILED)
        self.assertEqual(st.errors[-1].code, ErrorCode.FEATURE_MISMATCH)

    @unittest.skipUnless(HAS_REAL_MODEL, "real model file not available")
    def test_real_model_with_other_config_columns_is_feature_mismatch(self) -> None:
        c = load_config(overrides={"env": "testing", "detection": {"feature_columns": COLS[:-1]}})
        st = state_with([event("e1")])
        DetectionAgent(config=c).run(st)
        self.assertEqual(st.errors[-1].code, ErrorCode.FEATURE_MISMATCH)

    def test_object_without_predict_events_is_model_load_failed(self) -> None:
        st = state_with([event("e1")])
        DetectionAgent(model=object()).run(st)
        self.assertEqual(st.errors[-1].code, ErrorCode.MODEL_LOAD_FAILED)

    def test_event_with_missing_feature_is_skipped_with_recoverable_error(self) -> None:
        bad = event("bad", failed_logins_1m=9)
        bad.features.pop("dst_port")
        st = state_with([bad, event("ok", failed_logins_1m=9)])
        DetectionAgent(model=MockModel()).run(st)
        self.assertEqual(st.run_log[-1].status, AgentStatus.PARTIAL)
        self.assertEqual([d.event_ids[0] for d in st.detections], ["ok"])
        self.assertTrue(st.errors[0].recoverable)
        self.assertEqual(st.errors[0].code, ErrorCode.VALIDATION_ERROR)
        self.assertEqual(st.metadata[SUMMARY_KEY]["events_skipped"], 1)

    def test_one_unscorable_event_does_not_hide_the_others(self) -> None:
        st = state_with([event("boom", failed_logins_1m=9), event("fine", failed_logins_1m=9)])
        DetectionAgent(model=MockModel(fail_on=["boom"])).run(st)
        self.assertEqual(st.run_log[-1].status, AgentStatus.PARTIAL)
        self.assertEqual([d.event_ids[0] for d in st.detections], ["fine"])
        self.assertTrue(all(e.recoverable for e in st.errors))

    def test_nothing_scoreable_is_a_failure(self) -> None:
        st = state_with([event("a"), event("b")])
        DetectionAgent(model=MockModel(fail_on=["a", "b"])).run(st)
        self.assertEqual(st.run_log[-1].status, AgentStatus.FAILED)


class TestAlerts(unittest.TestCase):
    def test_severity_rule_follows_config_bands_at_every_boundary(self) -> None:
        gen = AlertGenerator(cfg())
        bands = {0.0: Severity.INFO, 0.1999: Severity.INFO, 0.20: Severity.LOW, 0.3999: Severity.LOW,
                 0.40: Severity.MEDIUM, 0.5999: Severity.MEDIUM, 0.60: Severity.HIGH,
                 0.7999: Severity.HIGH, 0.80: Severity.CRITICAL, 1.0: Severity.CRITICAL}
        for conf, expected in bands.items():
            self.assertEqual(gen.severity_for(conf), expected, conf)

    def test_severity_uses_configured_thresholds_not_hardcoded_ones(self) -> None:
        c = load_config(overrides={"env": "testing", "risk": {
            "severity_thresholds": {"low": 10.0, "medium": 20.0, "high": 30.0, "critical": 40.0}}})
        self.assertEqual(AlertGenerator(c).severity_for(0.45), Severity.CRITICAL)
        self.assertEqual(AlertGenerator(cfg()).severity_for(0.45), Severity.MEDIUM)

    def test_one_alert_per_detection_same_order_and_json_safe(self) -> None:
        st = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent(model=MockModel()).run(st)
        alerts = st.metadata[ALERTS_KEY]
        self.assertEqual([a["detection_id"] for a in alerts], [d.detection_id for d in st.detections])
        json.dumps(alerts)                                       # JSON-safe (rule R10)
        self.assertEqual(len({a["alert_id"] for a in alerts}), len(alerts))
        for a, d in zip(alerts, st.detections):
            self.assertEqual(a["attack_type"], d.attack_type.value)
            self.assertEqual(a["confidence"], round(d.confidence, 6))
            self.assertIn(a["severity"], {s.value for s in Severity})
            self.assertEqual(a["src_ip"], "203.0.113.50")
            self.assertTrue(a["summary"].endswith("."))
            self.assertIn("severity_basis", a)

    def test_summary_counts_add_up(self) -> None:
        st = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent(model=MockModel()).run(st)
        s = st.metadata[SUMMARY_KEY]
        self.assertEqual(s["detections"], len(st.detections))
        self.assertEqual(sum(s["by_attack_type"].values()), len(st.detections))
        self.assertEqual(sum(s["by_severity"].values()), len(st.detections))
        self.assertEqual(s["events_scored"], len(st.events))
        self.assertTrue(s["model_is_mock"])
        json.dumps(s)


@unittest.skipUnless(HAS_REAL_MODEL, "real model file not available")
class TestRealModel(unittest.TestCase):
    def test_runs_on_mock_events_and_matches_schema(self) -> None:
        st = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent(config=cfg(confidence_threshold=0.2)).run(st)
        self.assertIn(st.run_log[-1].status, (AgentStatus.SUCCESS, AgentStatus.PARTIAL))
        known = {e.event_id for e in st.events}
        self.assertGreater(len(st.detections), 0)
        for d in st.detections:
            self.assertTrue(set(d.event_ids) <= known)
            self.assertNotEqual(d.attack_type, AttackType.NORMAL)
            self.assertGreaterEqual(d.confidence, 0.2)
            self.assertTrue(all(k in COLS for k in d.explanation))
        self.assertFalse(st.metadata[SUMMARY_KEY]["model_is_mock"])

    def test_model_file_is_never_modified(self) -> None:
        before = hashlib.sha256(MODEL_FILE.read_bytes()).hexdigest()
        st = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent().run(st)
        self.assertEqual(hashlib.sha256(MODEL_FILE.read_bytes()).hexdigest(), before)

    def test_events_are_not_modified_by_scoring(self) -> None:
        st = make_mock_state(up_to=AgentName.DETECTION)
        snapshot = copy.deepcopy([e.to_dict() for e in st.events])
        DetectionAgent().run(st)
        self.assertEqual([e.to_dict() for e in st.events], snapshot)

    def test_default_config_threshold_is_respected_even_if_model_flags_more(self) -> None:
        st = make_mock_state(up_to=AgentName.DETECTION)
        DetectionAgent(config=cfg(confidence_threshold=1.0)).run(st)
        s = st.metadata[SUMMARY_KEY]
        self.assertEqual(s["detections"], 0)
        self.assertEqual(s["flagged_by_model"], s["below_confidence_threshold"] + s["inconsistent_predictions"])


class TestStaticGuarantees(unittest.TestCase):
    def test_agent_never_imports_training_code_or_calls_fit(self) -> None:
        pkg = _ROOT / "agents" / "detection_agent"
        for f in pkg.glob("*.py"):
            code = "\n".join(l for l in f.read_text().splitlines() if not l.lstrip().startswith(("#", '"', "'")))
            self.assertNotIn("ml.training", code, f.name)
            self.assertNotIn(".fit(", code, f.name)
            self.assertNotIn("joblib.dump", code, f.name)

    def test_cannot_override_run(self) -> None:
        with self.assertRaises(TypeError):
            class Bad(DetectionAgent):  # noqa: D401
                def run(self, state):  # type: ignore[override]
                    return state


if __name__ == "__main__":
    unittest.main()
