"""Person 9 Supervisor Agent.

Runs AFTER the existing ResponseAgent. It is deliberately not a BaseAgent because
schema v1.0.0 has no AgentName.SUPERVISOR and no supervisor-owned SharedState field.
All supervisor outputs are stored under state.metadata["supervisor.*"].
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.shared_state import AgentStatus, ErrorCode, PipelineStage, Severity
from .report_generator import SupervisorReportGenerator


class SupervisorAgent:
    """Validate, aggregate and report a completed SharedState without owning its fields."""

    METADATA_PREFIX = "supervisor."

    def __init__(self, config: Any = None, report_generator: Optional[SupervisorReportGenerator] = None):
        if config is None:
            from config import get_config
            config = get_config()
        self.config = config
        self.report_generator = report_generator or SupervisorReportGenerator(config)

    def run(self, state):
        """Analyze state in-place; return the same state. Never overwrites upstream outputs."""
        started = datetime.now(timezone.utc).isoformat()
        validation = self.validate_state(state)
        incidents = self._build_incidents(state)
        workflow = self._workflow_status(state, validation)
        report = self.report_generator.build_report(state, incidents, validation, workflow)

        output_paths: Dict[str, str] = {}
        report_error = None
        try:
            output_paths = self.report_generator.write_report(report, state.run_id)
        except (OSError, ValueError) as exc:
            report_error = f"{type(exc).__name__}: {exc}"
            validation["errors"].append({
                "code": ErrorCode.IO_ERROR.value,
                "message": f"Could not write Supervisor report: {report_error}",
                "recoverable": True,
            })
            workflow = self._workflow_status(state, validation)
            report["workflow"] = workflow
            report["validation"] = validation

        report["output_paths"] = output_paths
        state.metadata["supervisor.workflow_status"] = workflow
        state.metadata["supervisor.validation"] = validation
        state.metadata["supervisor.incidents"] = incidents
        state.metadata["supervisor.final_report"] = report
        state.metadata["supervisor.started_at"] = started
        state.metadata["supervisor.finished_at"] = datetime.now(timezone.utc).isoformat()
        state.metadata["supervisor.output_paths"] = output_paths
        state.metadata["supervisor.version"] = "1.0.0"
        return state

    def validate_state(self, state) -> Dict[str, Any]:
        """Check cross-agent references and completeness using the v1.0.0 contracts."""
        issues: List[Dict[str, Any]] = []
        warnings: List[Dict[str, Any]] = []

        def issue(code: str, message: str, severity: str = "error"):
            item = {"code": code, "message": message}
            (issues if severity == "error" else warnings).append(item)

        event_ids = [e.event_id for e in state.events]
        event_set = set(event_ids)
        if len(event_ids) != len(event_set):
            issue("duplicate_event_id", "Event IDs are not unique.")
        detection_ids = [d.detection_id for d in state.detections]
        detection_set = set(detection_ids)
        if len(detection_ids) != len(detection_set):
            issue("duplicate_detection_id", "Detection IDs are not unique.")

        for detection in state.detections:
            missing = sorted(set(detection.event_ids) - event_set)
            if missing:
                issue("unknown_detection_event", f"{detection.detection_id} references unknown events: {missing}")

        inv_by_detection: Dict[str, list] = {}
        for inv in state.investigations:
            inv_by_detection.setdefault(inv.detection_id, []).append(inv)
            if inv.detection_id not in detection_set:
                issue("orphan_investigation", f"Investigation {inv.investigation_id} has no matching detection.")
            related = set(inv.related_event_ids)
            if not related.issubset(event_set):
                issue("unknown_investigation_event", f"Investigation {inv.investigation_id} references unknown events.")
            detection = next((d for d in state.detections if d.detection_id == inv.detection_id), None)
            if detection and not set(detection.event_ids).issubset(related):
                issue("missing_seed_event", f"Investigation {inv.investigation_id} omits detection event references.")
        for detection_id in detection_set:
            count = len(inv_by_detection.get(detection_id, []))
            if count != 1:
                issue("investigation_cardinality", f"Detection {detection_id} has {count} investigations; expected exactly one.")

        risk_by_detection: Dict[str, list] = {}
        assessment_ids = set()
        for risk in state.risk_assessments:
            risk_by_detection.setdefault(risk.detection_id, []).append(risk)
            if risk.detection_id not in detection_set:
                issue("orphan_risk_assessment", f"Risk assessment {risk.assessment_id} has no matching detection.")
            if risk.assessment_id in assessment_ids:
                issue("duplicate_assessment_id", f"Duplicate assessment ID: {risk.assessment_id}.")
            assessment_ids.add(risk.assessment_id)
            if risk.investigation_id:
                matches = inv_by_detection.get(risk.detection_id, [])
                if not any(inv.investigation_id == risk.investigation_id for inv in matches):
                    issue("risk_investigation_mismatch", f"Risk assessment {risk.assessment_id} references a mismatched investigation.")
        for detection_id in detection_set:
            count = len(risk_by_detection.get(detection_id, []))
            if count != 1:
                issue("risk_cardinality", f"Detection {detection_id} has {count} risk assessments; expected exactly one.")

        for action in state.responses:
            if action.assessment_id not in assessment_ids:
                issue("orphan_response", f"Response {action.action_id} references unknown assessment {action.assessment_id}.")
            if action.automated:
                issue("automated_response_forbidden", f"Response {action.action_id} is marked automated.")
            if getattr(action.status, "value", action.status) != "proposed":
                issue("response_status_unexpected", f"Response {action.action_id} is not in proposed status.", "warning")

        if state.report is None:
            issue("missing_response_report", "Response Agent did not provide state.report.")
        elif state.report.run_id != state.run_id:
            issue("report_run_id_mismatch", "Response report run_id does not match SharedState.run_id.")
        else:
            expected = {
                "events": len(state.events), "detections": len(state.detections),
                "investigations": len(state.investigations), "responses": len(state.responses),
            }
            for key, value in expected.items():
                actual = state.report.totals.get(key)
                if actual != value:
                    issue("report_total_mismatch", f"Response report total '{key}' is {actual}; expected {value}.")

        completed = {getattr(r.agent, "value", r.agent): getattr(r.status, "value", r.status)
                     for r in state.run_log}
        for agent in ("ingestion", "detection", "investigation", "risk", "response"):
            status = completed.get(agent)
            if status is None:
                issue("missing_agent_run", f"No run-log record found for {agent}.")
            elif status == AgentStatus.FAILED.value:
                issue("agent_failed", f"{agent} agent failed.")
            elif status in (AgentStatus.PARTIAL.value, AgentStatus.SKIPPED.value):
                warnings.append({"code": "agent_non_success", "message": f"{agent} completed with status {status}."})

        return {
            "valid": not issues,
            "errors": issues,
            "warnings": warnings,
            "counts": {
                "events": len(state.events), "detections": len(state.detections),
                "investigations": len(state.investigations),
                "risk_assessments": len(state.risk_assessments), "responses": len(state.responses),
            },
        }

    def _build_incidents(self, state) -> List[Dict[str, Any]]:
        events = {e.event_id: e for e in state.events}
        investigations = {}
        for inv in state.investigations:
            investigations.setdefault(inv.detection_id, inv)
        risks = {}
        for risk in state.risk_assessments:
            risks.setdefault(risk.detection_id, risk)
        responses_by_assessment = {}
        for action in state.responses:
            responses_by_assessment.setdefault(action.assessment_id, []).append(action)

        incidents = []
        for detection in sorted(state.detections, key=lambda d: (d.detected_at, d.detection_id)):
            inv = investigations.get(detection.detection_id)
            risk = risks.get(detection.detection_id)
            seed_events = [events[eid] for eid in detection.event_ids if eid in events]
            related_ids = list(dict.fromkeys(
                (inv.related_event_ids if inv else []) + detection.event_ids
            ))
            related_events = [events[eid] for eid in related_ids if eid in events]
            actions = responses_by_assessment.get(risk.assessment_id, []) if risk else []
            incidents.append({
                "incident_id": "incident-" + detection.detection_id,
                "detection_id": detection.detection_id,
                "investigation_id": inv.investigation_id if inv else None,
                "assessment_id": risk.assessment_id if risk else None,
                "attack_type": getattr(detection.attack_type, "value", detection.attack_type),
                "confidence": detection.confidence,
                "anomaly_score": detection.anomaly_score,
                "risk_score": risk.risk_score if risk else None,
                "severity": getattr(risk.severity, "value", risk.severity) if risk else None,
                "event_ids": [e.event_id for e in seed_events],
                "related_event_ids": [e.event_id for e in related_events],
                "event_trace": [
                    {"event_id": e.event_id, "timestamp": e.timestamp, "source": e.source,
                     "event_type": e.event_type, "src_ip": e.src_ip, "dst_ip": e.dst_ip,
                     "host": e.host, "user": e.user}
                    for e in related_events
                ],
                "investigation_summary": inv.summary if inv else None,
                "findings": list(inv.findings) if inv else [],
                "iocs": [ioc.to_dict() for ioc in inv.iocs] if inv else [],
                "tactics": list(inv.tactics) if inv else [],
                "techniques": list(inv.techniques) if inv else [],
                "response_recommendations": [a.to_dict() for a in actions],
                "status": "complete" if inv and risk else "incomplete",
            })
        return incidents

    @staticmethod
    def _workflow_status(state, validation):
        statuses = [getattr(r.status, "value", r.status) for r in state.run_log]
        if any(s == AgentStatus.FAILED.value for s in statuses) or getattr(state.stage, "value", state.stage) == PipelineStage.FAILED.value:
            return "blocked"
        expected = {"ingestion", "detection", "investigation", "risk", "response"}
        seen = {getattr(r.agent, "value", r.agent) for r in state.run_log}
        if not expected.issubset(seen):
            return "incomplete"
        if validation["errors"] or validation["warnings"] or any(s in ("partial", "skipped") for s in statuses):
            return "partial"
        return "completed"
