import json
from pathlib import Path

from agents.response_agent import ResponseAgent
from core.shared_state import ActionStatus, AgentName, AgentStatus, ErrorCode, make_mock_state


def test_recommendations_and_response_report_are_traceable(qa_config):
    state = make_mock_state(up_to=AgentName.RESPONSE)
    risk_before = [item.to_dict() for item in state.risk_assessments]

    ResponseAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.SUCCESS
    assert [item.to_dict() for item in state.risk_assessments] == risk_before
    assert state.responses
    risk_ids = {item.assessment_id for item in state.risk_assessments}
    assert all(action.assessment_id in risk_ids for action in state.responses)
    assert all(action.status == ActionStatus.PROPOSED and not action.automated
               for action in state.responses)
    assert state.report.run_id == state.run_id
    assert state.report.totals["responses"] == len(state.responses)
    report_path = Path(state.report.output_paths["json"])
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["run_id"] == state.run_id


def test_automatic_execution_setting_is_rejected(qa_config):
    state = make_mock_state(up_to=AgentName.RESPONSE)
    qa_config.response.auto_execute = True

    ResponseAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.FAILED
    assert state.errors[-1].code == ErrorCode.CONFIG_ERROR
    assert state.responses == []
    assert state.report is None


def test_temporary_risk_bridge_links_and_ranks_assessments(qa_config):
    from examples.response_risk_bridge import TemporaryRiskAgent

    state = make_mock_state(up_to=AgentName.RISK)
    by_detection = {item.detection_id: item for item in state.investigations}

    TemporaryRiskAgent(qa_config).run(state)

    assert state.run_log[-1].status == AgentStatus.SUCCESS
    assert state.metadata["risk.policy"] == "temporary_neutral_factors"
    assert len(state.risk_assessments) == len(state.detections) == 2
    scores = []
    for rank, assessment in enumerate(state.risk_assessments, start=1):
        assert assessment.rank == rank
        assert assessment.investigation_id == by_detection[assessment.detection_id].investigation_id
        assert 0 <= assessment.risk_score <= 100
        scores.append(assessment.risk_score)
    assert scores == sorted(scores, reverse=True)
