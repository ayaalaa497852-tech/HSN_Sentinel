import math

import pytest

from agents.detection_agent import DetectionAgent
from agents.detection_agent.detector import MockModel
from core.shared_state import AgentName, AgentStatus, ErrorCode, make_mock_state
from ml.sentinel_model import ModelError, SentinelModel


def test_detection_preserves_upstream_rows_and_links_each_alert(qa_config):
    state = make_mock_state(up_to=AgentName.DETECTION)
    original = [event.to_dict() for event in state.events]
    model = MockModel(feature_columns=qa_config.detection.feature_columns)

    DetectionAgent(qa_config, model=model).run(state)

    assert state.run_log[-1].status == AgentStatus.SUCCESS
    assert [event.to_dict() for event in state.events] == original
    assert state.detections
    alerts = state.metadata["detection.alerts"]
    assert len(alerts) == len(state.detections)
    event_ids = {event.event_id for event in state.events}
    for detection, alert in zip(state.detections, alerts, strict=True):
        assert alert["detection_id"] == detection.detection_id
        assert set(alert["event_ids"]) == set(detection.event_ids) <= event_ids
        assert detection.confidence >= qa_config.detection.confidence_threshold


def test_unavailable_model_produces_structured_failure(tmp_path, qa_config):
    qa_config.paths.models_dir = str(tmp_path)
    state = make_mock_state(up_to=AgentName.DETECTION)

    DetectionAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.FAILED
    assert state.errors[-1].code == ErrorCode.MODEL_NOT_FOUND
    assert not state.detections


def test_supplied_model_inference_is_repeatable_and_in_range(detector_model, qa_config):
    events = make_mock_state(up_to=AgentName.DETECTION).events
    predictions = detector_model.predict_events(events)
    assert list(detector_model.feature_columns) == qa_config.detection.feature_columns
    assert len(predictions) == len(events)
    assert [row.to_dict() for row in detector_model.predict_events(events)] == [
        row.to_dict() for row in predictions
    ]
    assert all(math.isfinite(p.confidence) and 0 <= p.confidence <= 1 for p in predictions)
    assert all(math.isfinite(p.anomaly_score) and 0 <= p.anomaly_score <= 1 for p in predictions)


def test_model_rejects_different_feature_order(qa_config):
    with pytest.raises(ModelError) as error:
        SentinelModel.load(qa_config.model_path(), list(reversed(qa_config.detection.feature_columns)))
    assert error.value.code == "feature_mismatch"


def test_supplied_model_matches_saved_synthetic_holdout(detector_model):
    import json
    from pathlib import Path

    from ml.training.evaluate import evaluate_model
    from ml.training.train import LABEL_COL, deduplicate, stratified_split, synthetic_dataset

    metrics_file = Path(__file__).resolve().parents[1] / "ml" / "evaluation" / "metrics.json"
    saved = json.loads(metrics_file.read_text(encoding="utf-8"))
    data = saved["data"]
    assert data["synthetic"]
    frame, _ = synthetic_dataset(
        rows_per_attack=data["rows_per_attack"], benign_rows=data["benign_rows"], seed=data["seed"]
    )
    frame, _ = deduplicate(frame, detector_model.feature_columns)
    _, held_out = stratified_split(frame[LABEL_COL], test_size=data["test_size"], seed=data["seed"])
    actual = evaluate_model(detector_model, frame.iloc[held_out].reset_index(drop=True))

    assert actual["n_samples"] == data["test_rows"]
    assert actual["binary"] == saved["test_metrics"]["binary"]
    assert actual["multiclass"]["macro_f1"] == saved["test_metrics"]["multiclass"]["macro_f1"]
