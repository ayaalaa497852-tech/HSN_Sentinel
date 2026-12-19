from dataclasses import replace

from agents.investigation_agent import InvestigationAgent
from core.shared_state import AgentName, AgentStatus, ErrorCode, make_mock_state


def test_investigation_retains_seed_evidence_and_orders_timeline(qa_config):
    state = make_mock_state(up_to=AgentName.INVESTIGATION)
    detection = state.detections[0]
    seed = state.events[0]
    out_of_window = replace(seed, event_id="evt-no-correlation", timestamp="2026-11-20T10:00:00Z")
    state.events = [out_of_window, *reversed(state.events)]
    original = [event.to_dict() for event in state.events]

    InvestigationAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.SUCCESS
    assert [event.to_dict() for event in state.events] == original
    assert len(state.investigations) == len(state.detections)
    result = state.investigations[0]
    assert result.detection_id == detection.detection_id
    assert set(detection.event_ids) <= set(result.related_event_ids)
    assert out_of_window.event_id not in result.related_event_ids
    assert [point.timestamp for point in result.timeline] == sorted(
        point.timestamp for point in result.timeline
    )
    assert seed.src_ip in {ioc.value for ioc in result.iocs}


def test_missing_detection_evidence_is_recorded_as_recoverable(qa_config):
    state = make_mock_state(up_to=AgentName.INVESTIGATION)
    state.detections[0].event_ids = ["evt-unavailable"]

    InvestigationAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.PARTIAL
    assert state.investigations[0].related_event_ids == []
    assert state.errors[-1].code == ErrorCode.VALIDATION_ERROR
    assert state.errors[-1].recoverable
