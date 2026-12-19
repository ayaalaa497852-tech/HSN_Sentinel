"""Offline demo using the architect's simulated events and Persons 6/7 code."""
from config import SentinelConfig
from core.shared_state import AgentName, make_mock_state
from agents.detection_agent import DetectionAgent, MockModel
from agents.investigation_agent import InvestigationAgent
from examples.response_risk_bridge import TemporaryRiskAgent
from agents.response_agent import ResponseAgent

def main():
    cfg=SentinelConfig()
    state=make_mock_state(up_to=AgentName.DETECTION)
    for agent in (DetectionAgent(config=cfg,model=MockModel()), InvestigationAgent(cfg), TemporaryRiskAgent(cfg), ResponseAgent(cfg)):
        agent.run(state)
        print(agent.name.value, state.run_log[-1].status.value)
        if state.run_log[-1].status.value=='failed':
            raise RuntimeError(state.errors[-1].message)
    print(state.to_json())

if __name__=='__main__': main()
