"""Structured report generation for Person 9's Supervisor Agent.

Creates a separate supervisor_report.* artifact. It never overwrites Person 8's report.*.
"""
from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import Any, Dict, List


class SupervisorReportGenerator:
    def __init__(self, config: Any):
        self.config = config

    def build_report(self, state, incidents: List[Dict[str, Any]],
                     validation: Dict[str, Any], workflow_status: str) -> Dict[str, Any]:
        severity_counts: Dict[str, int] = {}
        attack_counts: Dict[str, int] = {}
        for incident in incidents:
            severity = incident.get("severity") or "unassessed"
            attack = incident.get("attack_type") or "unknown"
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            attack_counts[attack] = attack_counts.get(attack, 0) + 1

        findings = []
        for incident in incidents:
            for finding in incident.get("findings", []):
                if finding and finding not in findings:
                    findings.append(finding)

        high_risk = sorted(
            [i for i in incidents if i.get("risk_score") is not None],
            key=lambda item: (-item["risk_score"], item["detection_id"]),
        )
        source_report = state.report.to_dict() if state.report is not None else None
        return {
            "schema_version": "1.0.0",
            "report_type": "supervisor_security_report",
            "run_id": state.run_id,
            "title": "Sentinel AI Comprehensive Security Report",
            "summary": (
                f"Analyzed {len(state.events)} events, identified {len(state.detections)} detections "
                f"and correlated {len(incidents)} incidents. "
                f"{len(state.responses)} response recommendations are available. "
                f"Workflow status: {workflow_status}."
            ),
            "workflow": {
                "status": workflow_status,
                "pipeline_stage": getattr(state.stage, "value", state.stage),
                "agent_runs": [
                    {
                        "agent": getattr(record.agent, "value", record.agent),
                        "status": getattr(record.status, "value", record.status),
                        "started_at": record.started_at,
                        "finished_at": record.finished_at,
                        "duration_ms": record.duration_ms,
                        "items_in": record.items_in,
                        "items_out": record.items_out,
                    }
                    for record in state.run_log
                ],
                "error_count": len(state.errors),
            },
            "totals": {
                "events": len(state.events),
                "detections": len(state.detections),
                "investigations": len(state.investigations),
                "risk_assessments": len(state.risk_assessments),
                "response_recommendations": len(state.responses),
                "incidents": len(incidents),
            },
            "severity_counts": dict(sorted(severity_counts.items())),
            "attack_type_counts": dict(sorted(attack_counts.items())),
            "top_findings": findings[:20],
            "highest_risk_incidents": high_risk[:10],
            "validation": validation,
            "incidents": incidents,
            "pipeline_errors": [error.to_dict() for error in state.errors],
            "response_agent_report": source_report,
            "safety": {
                "response_mode": "recommendation_only",
                "automated_actions_executed": False,
                "note": "Supervisor aggregates recommendations; it does not execute security actions.",
            },
            "output_paths": {},
        }

    def write_report(self, report: Dict[str, Any], run_id: str) -> Dict[str, str]:
        root = Path(self.config.resolve_path(self.config.paths.reports_dir)).resolve()
        if not run_id or Path(run_id).name != run_id or run_id in (".", ".."):
            raise ValueError("Invalid run_id; refusing to create an unsafe report path.")
        folder = (root / run_id).resolve()
        if folder.parent != root:
            raise ValueError("Supervisor report path escapes the configured reports directory.")
        folder.mkdir(parents=True, exist_ok=True)

        json_path = folder / "supervisor_report.json"
        markdown_path = folder / "supervisor_report.md"
        html_path = folder / "supervisor_report.html"
        payload = json.dumps(report, indent=2, ensure_ascii=False, default=str)
        markdown = self._to_markdown(report, payload)
        html = (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>Sentinel AI Comprehensive Security Report</title></head><body>"
            "<h1>Sentinel AI Comprehensive Security Report</h1>"
            f"<p>{escape(report['summary'])}</p><pre>{escape(payload)}</pre></body></html>"
        )

        # Atomic replacement prevents partially written artifacts.
        self._atomic_write(json_path, payload)
        self._atomic_write(markdown_path, markdown)
        self._atomic_write(html_path, html)
        return {
            "json": str(json_path),
            "markdown": str(markdown_path),
            "html": str(html_path),
        }

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(path)

    @staticmethod
    def _to_markdown(report: Dict[str, Any], json_payload: str) -> str:
        totals = report["totals"]
        lines = [
            "# Sentinel AI Comprehensive Security Report",
            "",
            report["summary"],
            "",
            "## Workflow",
            f"- Status: **{report['workflow']['status']}**",
            f"- Pipeline stage: `{report['workflow']['pipeline_stage']}`",
            f"- Pipeline errors: {report['workflow']['error_count']}",
            "",
            "## Summary",
        ]
        lines.extend(f"- {key.replace('_', ' ').title()}: {value}" for key, value in totals.items())
        lines.extend(["", "## Severity distribution"])
        lines.extend(f"- {key}: {value}" for key, value in report["severity_counts"].items())
        lines.extend(["", "## Top findings"])
        lines.extend(f"- {finding}" for finding in report["top_findings"])
        lines.extend(["", "## Incident traceability"])
        for incident in report["incidents"]:
            lines.extend([
                f"### {incident['incident_id']}",
                f"- Detection: `{incident['detection_id']}`",
                f"- Investigation: `{incident['investigation_id']}`",
                f"- Risk assessment: `{incident['assessment_id']}`",
                f"- Severity / score: {incident['severity']} / {incident['risk_score']}",
                f"- Events: {', '.join(incident['related_event_ids']) or 'None'}",
                f"- Recommendations: {len(incident['response_recommendations'])}",
            ])
        lines.extend(["", "## Full machine-readable data", "```json", json_payload, "```", ""])
        return "\n".join(lines)
