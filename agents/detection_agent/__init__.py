"""Sentinel AI Detection agent (Person 6).

    from agents.detection_agent import DetectionAgent          # contract import path
    DetectionAgent().run(state)                                 # real model from cfg.model_path()
    DetectionAgent(model=MockModel()).run(state)                # independent testing, no ml/ needed
"""
from agents.detection_agent.alert_generator import (
    ALERT_SCHEMA_VERSION, SEVERITY_RULE, AlertGenerator, SecurityAlert,
)
from agents.detection_agent.detector import (
    ALERTS_KEY, SUMMARY_KEY, DetectionAgent, MockModel, MockPrediction,
)

__all__ = ["ALERTS_KEY", "ALERT_SCHEMA_VERSION", "AlertGenerator", "DetectionAgent", "MockModel",
           "MockPrediction", "SEVERITY_RULE", "SUMMARY_KEY", "SecurityAlert"]
