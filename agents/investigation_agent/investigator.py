"""Person 7: Sentinel AI Investigation Agent.

The agent correlates existing LogEvent objects with Detection.event_ids, analyzes
only supplied evidence, creates one Investigation per Detection, and stores a
triage risk label in JSON-safe metadata (the Person 1 Investigation schema has
no risk_level field). It performs no network or host operations.
"""
from __future__ import annotations

from typing import Any, Dict, List

from config import get_config
from core.shared_state import (
    AgentName, AgentStatus, AttackType, BaseAgent, ErrorCode, Investigation,
    IOCType, Severity, SharedState,
)

from agents.investigation_agent.correlation import correlate_events
from agents.investigation_agent.evidence_analyzer import (
    attack_mapping, build_timeline, extract_iocs, infer_attack_sequence, repeated_patterns,
)

RISK_LEVELS_KEY = "investigation.risk_levels"
SUMMARY_KEY = "investigation.summary"


class InvestigationAgent(BaseAgent):
    """Correlate alerts with nearby events and produce structured investigations."""
    name = AgentName.INVESTIGATION

    def __init__(self, config: Any = None) -> None:
        super().__init__(config if config is not None else get_config())

    def process(self, state: SharedState) -> None:
        if not state.detections:
            state.write_output(self.name, "investigations", [])
            state.metadata[RISK_LEVELS_KEY] = {}
            state.metadata[SUMMARY_KEY] = {
                "detections_received": 0, "investigations_created": 0,
                "correlated_events": 0, "risk_levels": {},
            }
            return

        events_by_id = {event.event_id: event for event in state.events}
        investigations: List[Investigation] = []
        risk_levels: Dict[str, str] = {}
        total_related = 0
        watchlist = self.config.investigation.watchlist_ips
        window = self.config.investigation.correlation_window_seconds
        max_related = self.config.investigation.max_related_events

        for detection in state.detections:
            try:
                unknown_ids = [eid for eid in detection.event_ids if eid not in events_by_id]
                if unknown_ids:
                    state.add_error(
                        self.name, ErrorCode.VALIDATION_ERROR,
                        f"Detection {detection.detection_id} references unknown event id(s): {unknown_ids}",
                        recoverable=True,
                    )

                seed_events = [events_by_id[eid] for eid in detection.event_ids if eid in events_by_id]
                related = correlate_events(seed_events, state.events, window, max_related)
                related_ids = [event.event_id for event in related]
                total_related += len(related)

                findings = repeated_patterns(related)
                findings.extend(infer_attack_sequence(related))
                mapping = attack_mapping(detection.attack_type)
                tactics, techniques = ([mapping[0]], [mapping[1]]) if mapping else ([], [])
                if mapping:
                    findings.append(
                        f"Detection class {detection.attack_type.value} is associated with "
                        f"MITRE ATT&CK {mapping[1]} ({mapping[0]})."
                    )
                if watchlist:
                    matches = sorted({e.src_ip for e in related if e.src_ip in watchlist}
                                     | {e.dst_ip for e in related if e.dst_ip in watchlist})
                    for ip in matches:
                        findings.append(f"Observed IP {ip} matches the configured investigation watchlist.")
                if not related:
                    findings.append("No referenced event evidence was available for this detection.")

                confidence_score = max(0.0, min(100.0, float(detection.confidence) * 100.0))
                risk_level = Severity.from_score(
                    confidence_score, self.config.risk.severity_thresholds
                ).value
                risk_levels[detection.detection_id] = risk_level
                findings.append(f"Investigation triage risk level: {risk_level}.")

                if related:
                    first = related[0]
                    summary = (
                        f"Investigated {detection.attack_type.value.replace('_', ' ')} activity "
                        f"using {len(related)} related event(s); preliminary triage severity is {risk_level}."
                    )
                else:
                    summary = (
                        f"Investigation for {detection.attack_type.value.replace('_', ' ')} "
                        f"was limited because no referenced event evidence was available."
                    )

                investigations.append(Investigation(
                    detection_id=detection.detection_id,
                    summary=summary,
                    investigation_id="inv-" + detection.detection_id.removeprefix("det-"),
                    related_event_ids=related_ids,
                    timeline=build_timeline(related),
                    iocs=extract_iocs(related, watchlist),
                    affected_hosts=sorted({e.host for e in related if e.host}),
                    affected_users=sorted({e.user for e in related if e.user}),
                    tactics=tactics,
                    techniques=techniques,
                    findings=list(dict.fromkeys(findings)),
                    confidence=float(detection.confidence),
                ))
            except Exception as exc:  # per-detection isolation; preserve 1:1 contract
                state.add_error(
                    self.name, ErrorCode.VALIDATION_ERROR,
                    f"Could not fully investigate detection {detection.detection_id}: {type(exc).__name__}: {exc}",
                    recoverable=True,
                )
                risk_levels[detection.detection_id] = "unknown"
                investigations.append(Investigation(
                    detection_id=detection.detection_id,
                    summary="Investigation was limited by an evidence-processing error; no unsupported conclusion was made.",
                    investigation_id="inv-" + detection.detection_id.removeprefix("det-"),
                    related_event_ids=[],
                    timeline=[], iocs=[], affected_hosts=[], affected_users=[],
                    tactics=[], techniques=[],
                    findings=["Investigation incomplete; inspect the recorded recoverable agent error."],
                    confidence=0.0,
                ))

        state.write_output(self.name, "investigations", investigations)
        state.metadata[RISK_LEVELS_KEY] = risk_levels
        counts: Dict[str, int] = {}
        for level in risk_levels.values():
            counts[level] = counts.get(level, 0) + 1
        state.metadata[SUMMARY_KEY] = {
            "detections_received": len(state.detections),
            "investigations_created": len(investigations),
            "correlated_events": total_related,
            "risk_levels": counts,
        }
