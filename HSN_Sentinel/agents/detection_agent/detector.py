"""
agents/detection_agent/detector.py -- Sentinel AI Detection agent (Person 6).

    state.events  --(Person 5 model, incl. Person 4 preprocessing)-->  state.detections

What this module does (contract: integration_contracts.md section 4)
    1. Loads the trained model with `SentinelModel.load(cfg.model_path(), cfg.detection.feature_columns)`.
       The model bundle already contains the approved preprocessing pipeline (Person 4), so
       `model.predict_events(events)` applies preprocessing + classifier in one call, with the feature
       columns/order of `cfg.detection.feature_columns`. The model is NEVER retrained or modified here.
    2. Scores every event; keeps those the model flags as an attack with
       `confidence >= cfg.detection.confidence_threshold` (inclusive boundary).
    3. Writes one `Detection` per suspicious event to `state.detections`
       (EXACTLY the shared_state.Detection schema; benign events are not emitted).
    4. Publishes structured alerts + a run summary in `state.metadata` (see alert_generator.py).

Mock model for independent testing
    `DetectionAgent(model=MockModel())` needs no ml/ package, no scikit-learn and no model file.

Errors (all per the contract)
    model file absent ........ AgentFailure(model_not_found)
    model cannot be loaded ... AgentFailure(model_load_failed)
    column mismatch .......... AgentFailure(feature_mismatch)
    one event not scoreable .. state.add_error(validation_error, recoverable=True) and skip it
    no events ................ write [] (run ends SKIPPED)
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.shared_state import (
    AgentFailure, AgentName, AttackType, BaseAgent, Detection, ErrorCode, LogEvent,
    SharedState, parse_timestamp, utc_now_iso,
)

from agents.detection_agent.alert_generator import AlertGenerator

SUMMARY_KEY = "detection.summary"
ALERTS_KEY = "detection.alerts"


# --------------------------------------------------------------------------- #
# Mock model (independent testing; same duck-typed interface as ml.sentinel_model.SentinelModel)
# --------------------------------------------------------------------------- #
@dataclass
class MockPrediction:
    attack_type: str
    is_attack: bool
    confidence: float
    attack_probability: float
    anomaly_score: float = 0.0
    is_anomalous: bool = False
    class_probabilities: Dict[str, float] = field(default_factory=dict)
    explanation: Dict[str, float] = field(default_factory=dict)


class MockModel:
    """Deterministic rule-based stand-in for the real model. No files, no scikit-learn, no randomness.

    Rules (applied in this order, on `event.features`):
        failed_logins_1m     >= failed_logins  -> brute_force
        unique_dst_ports_1m  >= scan_ports     -> port_scan
        conn_count_1m        >= conn_burst     -> dos
        bytes_out            >= exfil_bytes    -> data_exfiltration
        otherwise                              -> normal
    Confidence of an attack = min(0.99, 0.5 + 0.5 * (value / (2 * limit))).
    `overrides={event_id: (attack_type, confidence)}` forces a specific prediction (boundary tests).
    `fail_on={event_id, ...}` makes those events raise, to exercise the "one event cannot be scored" path.
    """

    model_name = "mock_rule_model"
    model_version = "0.0.0-mock"

    def __init__(self, feature_columns: Optional[Sequence[str]] = None, failed_logins: float = 3.0,
                 scan_ports: float = 10.0, conn_burst: float = 100.0, exfil_bytes: float = 1_000_000.0,
                 overrides: Optional[Mapping[str, Tuple[str, float]]] = None,
                 fail_on: Optional[Sequence[str]] = None) -> None:
        if feature_columns is not None:
            self.feature_columns = list(feature_columns)
        self.limits = (("failed_logins_1m", failed_logins, AttackType.BRUTE_FORCE),
                       ("unique_dst_ports_1m", scan_ports, AttackType.PORT_SCAN),
                       ("conn_count_1m", conn_burst, AttackType.DOS),
                       ("bytes_out", exfil_bytes, AttackType.DATA_EXFILTRATION))
        self.overrides = dict(overrides or {})
        self.fail_on = set(fail_on or ())

    def info(self) -> Dict[str, Any]:
        return {"model_name": self.model_name, "model_version": self.model_version, "algorithm": "rules",
                "mock": True}

    def predict_events(self, events: Sequence[Any], top_k: int = 5) -> List[MockPrediction]:
        return [self._predict_one(e) for e in events]

    def _predict_one(self, ev: Any) -> MockPrediction:
        eid = getattr(ev, "event_id", None)
        if eid in self.fail_on:
            raise ValueError(f"mock model cannot score {eid}")
        if eid in self.overrides:
            attack, conf = self.overrides[eid]
            return self._make(str(attack), float(conf), {})
        feats = getattr(ev, "features", {}) or {}
        for key, limit, attack in self.limits:
            value = float(feats.get(key, 0.0))
            if value >= limit:
                conf = min(0.99, 0.5 + 0.5 * (value / (2.0 * limit)))
                return self._make(attack.value, conf, {key: 1.0})
        return self._make("normal", 0.95, {})

    @staticmethod
    def _make(attack_type: str, confidence: float, explanation: Dict[str, float]) -> MockPrediction:
        is_attack = attack_type != "normal"
        return MockPrediction(attack_type=attack_type, is_attack=is_attack, confidence=round(confidence, 6),
                              attack_probability=round(confidence if is_attack else 1.0 - confidence, 6),
                              explanation=explanation)


# --------------------------------------------------------------------------- #
# Detection agent
# --------------------------------------------------------------------------- #
class DetectionAgent(BaseAgent):
    """Reads `state.events`, writes `state.detections` (+ `detection.*` metadata)."""

    name = AgentName.DETECTION

    def __init__(self, config: Any = None, model: Any = None,
                 now_fn: Optional[Callable[[], str]] = None) -> None:
        super().__init__(config)
        self._model = model                          # injected model (e.g. MockModel) or None -> load real one
        self._now = now_fn or utc_now_iso            # injectable clock for deterministic tests
        self.alert_generator = AlertGenerator(self.config)

    # ------------------------------------------------------------------ #
    # Model loading
    # ------------------------------------------------------------------ #
    def _get_model(self) -> Any:
        cfg = self.config
        columns = list(cfg.detection.feature_columns)
        if self._model is None:
            try:
                from ml.sentinel_model import ModelError, SentinelModel   # lazy: mock runs need no ml/
            except ImportError as exc:
                raise AgentFailure(ErrorCode.MODEL_LOAD_FAILED, f"ml package cannot be imported: {exc}") from exc
            try:
                from ml.flow_model import REAL_MODEL_PATH, HybridModel
                if REAL_MODEL_PATH.exists():
                    self._model = HybridModel(cfg.model_path(), columns)
                else:
                    self._model = SentinelModel.load(cfg.model_path(), expected_feature_columns=columns)
            except ModelError as exc:
                raise AgentFailure(ErrorCode(exc.code), str(exc)) from exc
        model = self._model
        if not callable(getattr(model, "predict_events", None)):
            raise AgentFailure(ErrorCode.MODEL_LOAD_FAILED, "model has no predict_events() method")
        trained_on = getattr(model, "feature_columns", None)
        if trained_on is not None and list(trained_on) != columns:
            raise AgentFailure(ErrorCode.FEATURE_MISMATCH,
                               f"model expects {list(trained_on)} but config has {columns}")
        return model

    # ------------------------------------------------------------------ #
    def process(self, state: SharedState) -> None:
        cfg = self.config
        events: List[LogEvent] = list(state.events)
        threshold = float(cfg.detection.confidence_threshold)
        columns = list(cfg.detection.feature_columns)

        if not events:
            state.write_output(self.name, "detections", [])
            state.metadata[ALERTS_KEY] = []
            state.metadata[SUMMARY_KEY] = self._summary(None, threshold, 0, 0, 0, 0, [], [])
            return

        model = self._get_model()                                    # may raise AgentFailure

        # Contract I2: every feature key must be present. An event that breaks it cannot be scored.
        scorable: List[LogEvent] = []
        skipped = 0
        for ev in events:
            missing = [c for c in columns if c not in ev.features]
            if missing:
                skipped += 1
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR,
                                f"event {ev.event_id} skipped: missing features {missing}",
                                recoverable=True, details={"event_id": ev.event_id})
            else:
                scorable.append(ev)

        scored = self._score(model, scorable, state)
        skipped += sum(1 for _, p in scored if p is None)
        if scorable and all(p is None for _, p in scored):
            raise AgentFailure(ErrorCode.INTERNAL_ERROR, "the model could not score any event")

        detections: List[Detection] = []
        flagged = below = inconsistent = 0
        used_ids: set = set()
        for ev, pred in scored:
            if pred is None or not bool(getattr(pred, "is_attack", False)):
                continue
            flagged += 1
            attack = self._attack_type(getattr(pred, "attack_type", None))
            if attack is AttackType.NORMAL:                         # contract: never emit "normal"
                inconsistent += 1
                continue
            confidence = self._unit(getattr(pred, "confidence", 0.0))
            if confidence < threshold:                              # boundary is inclusive (>=)
                below += 1
                continue
            detections.append(Detection(
                event_ids=[ev.event_id], attack_type=attack, confidence=confidence,
                detection_id=self._detection_id(ev.event_id, used_ids),
                anomaly_score=self._unit(getattr(pred, "anomaly_score", 0.0)),
                model_name=str(getattr(model, "model_name", type(model).__name__)),
                model_version=str(cfg.detection.model_version),
                detected_at=self._now(),
                explanation=self._explanation(getattr(pred, "explanation", {}), columns)))

        by_id = {e.event_id: e for e in events}
        detections.sort(key=lambda d: (parse_timestamp(by_id[d.event_ids[0]].timestamp), d.detection_id))

        state.write_output(self.name, "detections", detections)
        alerts = self.alert_generator.build_all(detections, events)
        state.metadata[ALERTS_KEY] = alerts
        state.metadata[SUMMARY_KEY] = self._summary(model, threshold, len(events) - skipped, skipped, flagged,
                                                    below, detections, alerts, inconsistent)

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _score(self, model: Any, events: Sequence[LogEvent], state: SharedState
               ) -> List[Tuple[LogEvent, Optional[Any]]]:
        """Batch prediction; if the batch fails, score event by event so one bad event cannot hide the rest."""
        if not events:
            return []
        try:
            preds = list(model.predict_events(list(events)))
            if len(preds) != len(events):
                raise ValueError(f"model returned {len(preds)} predictions for {len(events)} events")
            return list(zip(events, preds))
        except Exception:                                           # noqa: BLE001 - isolate the culprit below
            pass
        out: List[Tuple[LogEvent, Optional[Any]]] = []
        for ev in events:
            try:
                one = list(model.predict_events([ev]))
                if len(one) != 1:
                    raise ValueError("model did not return exactly one prediction")
                out.append((ev, one[0]))
            except Exception as exc:                                # noqa: BLE001
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR,
                                f"event {ev.event_id} could not be scored: {type(exc).__name__}: {exc}",
                                recoverable=True, details={"event_id": ev.event_id})
                out.append((ev, None))
        return out

    @staticmethod
    def _attack_type(raw: Any) -> AttackType:
        """Model label -> AttackType. Flagged but not classifiable -> `anomaly` (contract)."""
        try:
            return AttackType(str(raw).strip().lower())
        except ValueError:
            return AttackType.ANOMALY

    @staticmethod
    def _unit(value: Any) -> float:
        try:
            v = float(value)
        except (TypeError, ValueError):
            return 0.0
        return min(max(v, 0.0), 1.0) if math.isfinite(v) else 0.0

    @staticmethod
    def _detection_id(event_id: str, used: set) -> str:
        """Deterministic 'det-<12 hex>' derived from the event id (rule R9); unique within a run."""
        n, new = 0, ""
        while True:
            seed = event_id if n == 0 else f"{event_id}#{n}"
            new = "det-" + hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]
            if new not in used:
                used.add(new)
                return new
            n += 1

    @staticmethod
    def _explanation(raw: Any, columns: Sequence[str]) -> Dict[str, float]:
        out: Dict[str, float] = {}
        if isinstance(raw, Mapping):
            for k, v in raw.items():
                try:
                    f = float(v)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(f):
                    out[str(k)] = round(f, 6)
        return out

    def _summary(self, model: Any, threshold: float, scored: int, skipped: int, flagged: int, below: int,
                 detections: Sequence[Detection], alerts: Sequence[Dict[str, Any]],
                 inconsistent: int = 0) -> Dict[str, Any]:
        by_type: Dict[str, int] = {}
        by_sev: Dict[str, int] = {}
        for d in detections:
            by_type[d.attack_type.value] = by_type.get(d.attack_type.value, 0) + 1
        for a in alerts:
            by_sev[a["severity"]] = by_sev.get(a["severity"], 0) + 1
        info = model.info() if model is not None and callable(getattr(model, "info", None)) else {}
        return {
            "model_name": str(getattr(model, "model_name", "")) if model is not None else "",
            "model_version": str(self.config.detection.model_version),
            "model_is_mock": bool(info.get("mock", False)),
            "model_attack_threshold": info.get("attack_threshold"),
            "confidence_threshold": threshold,
            "events_scored": scored,
            "events_skipped": skipped,
            "flagged_by_model": flagged,
            "below_confidence_threshold": below,
            "inconsistent_predictions": inconsistent,
            "detections": len(detections),
            "by_attack_type": by_type,
            "by_severity": by_sev,
        }
