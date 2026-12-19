import json
import tempfile
import unittest
from pathlib import Path

from config import SentinelConfig
from core.shared_state import AgentName, AgentStatus, make_mock_state
from agents.response_agent import ResponseAgent
from agents.supervisor_agent import SupervisorAgent


class SupervisorAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cfg = SentinelConfig()
        self.cfg.paths.reports_dir = self.temp.name
        self.state = make_mock_state()
        self.original_response_report = self.state.report.to_dict()

    def test_complete_workflow_and_reports(self):
        result = SupervisorAgent(self.cfg).run(self.state)
        self.assertIs(result, self.state)
        self.assertEqual(result.metadata["supervisor.workflow_status"], "completed")
        self.assertTrue(result.metadata["supervisor.validation"]["valid"])
        paths = result.metadata["supervisor.output_paths"]
        self.assertEqual(set(paths), {"json", "markdown", "html"})
        for path in paths.values():
            self.assertTrue(Path(path).is_file())
        data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        self.assertEqual(data["totals"]["events"], 5)
        self.assertEqual(data["totals"]["incidents"], 2)
        self.assertEqual(data["incidents"][0]["event_trace"][0]["event_id"], "evt-0001")

    def test_does_not_overwrite_response_report_or_agent_outputs(self):
        detections = [d.to_dict() for d in self.state.detections]
        responses = [r.to_dict() for r in self.state.responses]
        response_report = self.state.report.to_dict()
        SupervisorAgent(self.cfg).run(self.state)
        self.assertEqual(self.state.report.to_dict(), response_report)
        self.assertEqual([d.to_dict() for d in self.state.detections], detections)
        self.assertEqual([r.to_dict() for r in self.state.responses], responses)
        self.assertEqual(self.state.metadata["supervisor.final_report"]["response_agent_report"], self.original_response_report)

    def test_detects_broken_event_reference(self):
        self.state.events = [e for e in self.state.events if e.event_id != "evt-0001"]
        SupervisorAgent(self.cfg).run(self.state)
        validation = self.state.metadata["supervisor.validation"]
        self.assertFalse(validation["valid"])
        self.assertTrue(any(x["code"] == "unknown_detection_event" for x in validation["errors"]))
        self.assertEqual(self.state.metadata["supervisor.workflow_status"], "partial")

    def test_detects_missing_investigation(self):
        self.state.investigations.pop()
        SupervisorAgent(self.cfg).run(self.state)
        codes = {x["code"] for x in self.state.metadata["supervisor.validation"]["errors"]}
        self.assertIn("investigation_cardinality", codes)

    def test_incomplete_pipeline_is_marked_incomplete(self):
        state = make_mock_state(up_to=AgentName.RESPONSE)
        SupervisorAgent(self.cfg).run(state)
        self.assertEqual(state.metadata["supervisor.workflow_status"], "incomplete")

    def test_real_response_agent_integration(self):
        state = make_mock_state(up_to=AgentName.RESPONSE)
        ResponseAgent(self.cfg).run(state)
        self.assertIn(state.run_log[-1].status, (AgentStatus.SUCCESS, AgentStatus.PARTIAL))
        SupervisorAgent(self.cfg).run(state)
        self.assertIn(state.metadata["supervisor.workflow_status"], ("completed", "partial"))
        self.assertTrue(state.metadata["supervisor.final_report"]["response_agent_report"])

    def test_unsafe_run_id_rejected_without_path_escape(self):
        state = make_mock_state()
        state.run_id = "../outside"
        SupervisorAgent(self.cfg).run(state)
        self.assertEqual(state.metadata["supervisor.output_paths"], {})
        self.assertEqual(state.metadata["supervisor.workflow_status"], "partial")


if __name__ == "__main__":
    unittest.main()
