import json
from pathlib import Path

from agents.supervisor_agent import SupervisorAgent
from core.shared_state import AgentName, make_mock_state


def test_supervisor_writes_linked_report_and_retains_response_report(qa_config):
    state = make_mock_state()
    response_report = state.report.to_dict()

    assert SupervisorAgent(qa_config).run(state) is state

    assert state.report.to_dict() == response_report
    assert state.metadata["supervisor.workflow_status"] == "completed"
    assert state.metadata["supervisor.validation"]["valid"]
    incidents = state.metadata["supervisor.incidents"]
    assert {item["detection_id"] for item in incidents} == {
        item.detection_id for item in state.detections
    }
    outputs = state.metadata["supervisor.output_paths"]
    assert Path(outputs["markdown"]).is_file()
    report = json.loads(Path(outputs["json"]).read_text(encoding="utf-8"))
    assert report["run_id"] == state.run_id
    assert report["totals"]["incidents"] == len(incidents)


def test_supervisor_reports_unknown_evidence_and_missing_stages(qa_config):
    state = make_mock_state(up_to=AgentName.INVESTIGATION)
    state.detections[0].event_ids = ["evt-unknown"]

    SupervisorAgent(qa_config).run(state)

    assert state.metadata["supervisor.workflow_status"] == "incomplete"
    result = state.metadata["supervisor.validation"]
    assert not result["valid"]
    assert {"unknown_detection_event", "missing_agent_run"} <= {
        item["code"] for item in result["errors"]
    }
