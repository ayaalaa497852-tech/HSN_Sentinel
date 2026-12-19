import json
import tempfile
import unittest
from pathlib import Path
from config import SentinelConfig
from core.shared_state import AgentName, AgentStatus, ActionStatus, ActionType, AttackType, make_mock_state
from agents.response_agent import ResponseAgent
from agents.response_agent.response_rules import APPROVAL_REQUIRED, RULES

class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.cfg = SentinelConfig(); self.cfg.paths.reports_dir=self.tmp.name
        self.cfg.response.report_formats=['json','markdown','html']
        self.state=make_mock_state(up_to=AgentName.RESPONSE)
    def run_agent(self):
        ResponseAgent(self.cfg).run(self.state)
        return self.state.run_log[-1].status
    def test_reports_and_approval(self):
        self.assertEqual(self.run_agent(),AgentStatus.SUCCESS)
        self.assertTrue(self.state.responses)
        approval=self.state.metadata['response.human_approval_required']
        for a in self.state.responses:
            self.assertFalse(a.automated); self.assertEqual(a.status,ActionStatus.PROPOSED)
            self.assertEqual(approval[a.action_id],a.action_type in APPROVAL_REQUIRED)
        self.assertTrue(any(approval.values()))
        self.assertEqual([a.priority for a in self.state.responses],sorted(a.priority for a in self.state.responses))
        for p in self.state.report.output_paths.values(): self.assertTrue(Path(p).is_file())
        data=json.loads(Path(self.state.report.output_paths['json']).read_text())
        self.assertEqual(data['totals']['responses'],len(self.state.responses))
        self.assertEqual(data['mode'],'recommendation_only')
    def test_auto_execute_rejected(self):
        self.cfg.response.auto_execute=True
        self.assertEqual(self.run_agent(),AgentStatus.FAILED); self.assertFalse(self.state.responses)
    def test_empty(self):
        self.state.events=[]; self.state.detections=[]; self.state.investigations=[]; self.state.risk_assessments=[]
        self.assertEqual(self.run_agent(),AgentStatus.SUCCESS); self.assertEqual(self.state.responses,[])
        self.assertTrue(self.state.report)
    def test_action_limit(self):
        self.cfg.response.max_actions_per_assessment=1
        self.assertEqual(self.run_agent(),AgentStatus.SUCCESS)
        self.assertEqual(len(self.state.responses),len(self.state.risk_assessments))
    def test_deterministic(self):
        self.run_agent(); before=[a.to_dict() for a in self.state.responses]
        self.run_agent(); self.assertEqual(before,[a.to_dict() for a in self.state.responses])
    def test_unknown_and_missing_target(self):
        for d in self.state.detections: d.attack_type=AttackType.UNKNOWN
        for e in self.state.events: e.src_ip=e.dst_ip=e.user=e.host=None
        self.assertEqual(self.run_agent(),AgentStatus.SUCCESS)
        self.assertTrue(all(a.action_type==ActionType.NO_ACTION for a in self.state.responses))
    def test_all_attack_types(self):
        self.assertEqual(set(RULES),set(AttackType))
        for kind in AttackType:
            with self.subTest(kind=kind):
                for d in self.state.detections: d.attack_type=kind
                self.assertEqual(self.run_agent(),AgentStatus.SUCCESS)
    def test_missing_investigation(self):
        self.state.investigations=[]
        self.assertEqual(self.run_agent(),AgentStatus.PARTIAL)
        self.assertTrue(all(a.action_type not in APPROVAL_REQUIRED for a in self.state.responses))
    def test_missing_risk_stage(self):
        self.state=make_mock_state(up_to=AgentName.RISK)
        self.assertEqual(self.run_agent(),AgentStatus.FAILED)
    def test_json_failure(self):
        p=Path(self.tmp.name)/'notdir'; p.write_text('file'); self.cfg.paths.reports_dir=str(p)
        self.assertEqual(self.run_agent(),AgentStatus.FAILED)
    def test_real_investigation_bridge(self):
        from agents.investigation_agent import InvestigationAgent
        from examples.response_risk_bridge import TemporaryRiskAgent
        self.state=make_mock_state(up_to=AgentName.INVESTIGATION)
        InvestigationAgent(self.cfg).run(self.state)
        self.assertTrue(self.state.investigations)
        TemporaryRiskAgent(self.cfg).run(self.state)
        self.assertEqual(self.run_agent(),AgentStatus.SUCCESS)
        self.assertTrue(self.state.responses)

if __name__=='__main__': unittest.main()
