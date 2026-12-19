"""Runs the pipeline agents in PIPELINE_ORDER (integration_contracts.md section 8).

The Supervisor is not a pipeline agent; call it after `run()` (see main.py).
"""
from config import get_config
from core.shared_state import (AgentName, AgentStatus, ErrorCode, PIPELINE_ORDER, PipelineStage,
                               RawInput, SharedState)


def default_agents(config):
    from agents.detection_agent import DetectionAgent
    from agents.investigation_agent import InvestigationAgent
    from agents.monitor_agent.monitor import MonitorAgent
    from agents.response_agent import ResponseAgent
    from agents.risk_agent import RiskAgent

    classes = (MonitorAgent, DetectionAgent, InvestigationAgent, RiskAgent, ResponseAgent)
    return {cls.name: cls(config=config) for cls in classes}


class Orchestrator:
    def __init__(self, config=None, agents=None):
        self.config = config or get_config()
        self.agents = {**default_agents(self.config), **(agents or {})}

    def run(self, raw_input: RawInput) -> SharedState:
        return self.run_state(SharedState(raw_input=raw_input))

    def run_state(self, state: SharedState) -> SharedState:
        policy = self.config.pipeline
        failed = False
        for name in PIPELINE_ORDER:
            retries = 0
            while True:
                self.agents[name].run(state)
                record = state.run_log[-1]
                if record.duration_ms > policy.agent_timeout_seconds * 1000:
                    state.add_error(name, ErrorCode.TIMEOUT, f"{name.value} exceeded the time limit",
                                    recoverable=True)
                retryable = bool(state.errors) and state.errors[-1].agent == name and state.errors[-1].recoverable
                if record.status != AgentStatus.FAILED or not retryable or retries >= policy.max_retries:
                    break
                retries += 1
            if record.status == AgentStatus.FAILED:
                failed = True
                if not policy.continue_on_error:
                    break
        if failed:
            state.stage = PipelineStage.FAILED
        return state
