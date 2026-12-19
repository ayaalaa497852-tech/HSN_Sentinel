"""
agents/detection_agent/alert_generator.py -- Severity and structured security alerts.

OWNER: Person 6 (ML Integration Engineer).

Why this lives OUTSIDE the `Detection` object
    The agreed Detection schema (core.shared_state.Detection) has no severity or alert fields, and the
    contract says severity belongs to the Risk agent (RiskAssessment.severity). To keep the Detection output
    EXACTLY on schema, alerts are published in `state.metadata["detection.alerts"]` (contract rule R10:
    extra info goes in metadata, JSON-safe values only). Downstream agents may ignore them.

Documented severity rule (version 1, "preliminary severity")
    detection_score = 100 * Detection.confidence                      (0-100 scale, same as risk_score)
    severity        = Severity.from_score(detection_score, cfg.risk.severity_thresholds)

        score >= critical band -> critical      score >= high band -> high
        score >= medium band   -> medium        score >= low band  -> low        else -> info

    * It is the SAME function and the SAME bands the contract prescribes for the Risk agent (section 6), and
      the bands come from `config.risk.severity_thresholds` (rule R8: nothing hard-coded here).
    * It is only a first triage label. The Risk agent still computes the final risk_score and severity
      using asset criticality, event volume, IOC reputation and recurrence.

Pure functions / no I/O, no randomness: the same Detection + events always give the same alert.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

from core.shared_state import AttackType, Detection, LogEvent, Severity

ALERT_SCHEMA_VERSION = "1.0.0"

SEVERITY_RULE = ("preliminary severity = Severity.from_score(100 * confidence, risk.severity_thresholds); "
                 "the Risk agent assigns the final severity")

# Presentation text only (not a tunable value): human friendly names for the AttackType vocabulary.
_TITLES: Dict[str, str] = {
    AttackType.DOS.value: "Denial-of-service traffic",
    AttackType.PORT_SCAN.value: "Port scan",
    AttackType.BRUTE_FORCE.value: "Brute-force attempt",
    AttackType.MALWARE.value: "Possible malware activity",
    AttackType.DATA_EXFILTRATION.value: "Possible data exfiltration",
    AttackType.PRIVILEGE_ESCALATION.value: "Possible privilege escalation",
    AttackType.PHISHING.value: "Possible phishing activity",
    AttackType.ANOMALY.value: "Anomalous activity",
    AttackType.UNKNOWN.value: "Suspicious activity",
}


@dataclass
class SecurityAlert:
    """JSON-safe alert for one Detection (one alert per Detection, same order)."""
    alert_id: str
    detection_id: str
    event_ids: List[str]
    attack_type: str
    severity: str
    confidence: float
    anomaly_score: float
    title: str
    summary: str
    first_seen: str
    last_seen: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    user: Optional[str] = None
    host: Optional[str] = None
    top_features: Dict[str, float] = field(default_factory=dict)
    model_name: str = ""
    model_version: str = ""
    detected_at: str = ""
    severity_basis: str = SEVERITY_RULE
    schema_version: str = ALERT_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _finite(value: Any, default: float = 0.0) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    return v if math.isfinite(v) else default


class AlertGenerator:
    """Builds `SecurityAlert`s from `Detection`s. All tunables come from the injected config."""

    def __init__(self, config: Any, top_k: int = 3) -> None:
        self.config = config
        self.top_k = int(top_k)

    # ------------------------------------------------------------------ #
    def severity_for(self, confidence: float) -> Severity:
        """The documented rule (see module docstring)."""
        score = 100.0 * min(max(_finite(confidence), 0.0), 1.0)
        return Severity.from_score(score, self.config.risk.severity_thresholds)

    @staticmethod
    def alert_id_for(detection_id: str) -> str:
        """Deterministic id: 'alr-' + 12 hex chars derived from the detection id."""
        return "alr-" + hashlib.sha1(detection_id.encode("utf-8")).hexdigest()[:12]

    # ------------------------------------------------------------------ #
    def build(self, detection: Detection, events_by_id: Mapping[str, LogEvent]) -> SecurityAlert:
        events = [events_by_id[i] for i in detection.event_ids if i in events_by_id]
        events.sort(key=lambda e: (e.timestamp, e.event_id))
        first = events[0] if events else None
        stamps = [e.timestamp for e in events]
        attack = detection.attack_type.value
        severity = self.severity_for(detection.confidence)
        top = sorted(detection.explanation.items(), key=lambda kv: (-kv[1], kv[0]))[: self.top_k]
        return SecurityAlert(
            alert_id=self.alert_id_for(detection.detection_id),
            detection_id=detection.detection_id,
            event_ids=list(detection.event_ids),
            attack_type=attack,
            severity=severity.value,
            confidence=round(_finite(detection.confidence), 6),
            anomaly_score=round(_finite(detection.anomaly_score), 6),
            title=_TITLES.get(attack, "Suspicious activity"),
            summary=self._summary(detection, severity, first, len(detection.event_ids)),
            first_seen=stamps[0] if stamps else detection.detected_at,
            last_seen=stamps[-1] if stamps else detection.detected_at,
            src_ip=first.src_ip if first else None,
            dst_ip=first.dst_ip if first else None,
            src_port=first.src_port if first else None,
            dst_port=first.dst_port if first else None,
            protocol=first.protocol if first else None,
            user=first.user if first else None,
            host=first.host if first else None,
            top_features={k: round(_finite(v), 4) for k, v in top},
            model_name=detection.model_name,
            model_version=detection.model_version,
            detected_at=detection.detected_at,
        )

    def build_all(self, detections: Iterable[Detection], events: Iterable[LogEvent]) -> List[Dict[str, Any]]:
        """One JSON-safe alert dict per detection, in the order of `detections`."""
        by_id = {e.event_id: e for e in events}
        return [self.build(d, by_id).to_dict() for d in detections]

    # ------------------------------------------------------------------ #
    @staticmethod
    def _summary(det: Detection, severity: Severity, first: Optional[LogEvent], n_events: int) -> str:
        title = _TITLES.get(det.attack_type.value, "Suspicious activity")
        src = first.src_ip if first and first.src_ip else "unknown source"
        text = f"{title} detected ({severity.value} severity, {det.confidence:.0%} confidence) from {src}"
        if first and first.dst_ip:
            port = f":{first.dst_port}" if first.dst_port is not None else ""
            text += f" to {first.dst_ip}{port}"
        if first and first.protocol:
            text += f" over {first.protocol}"
        if first and first.user:
            text += f" (user {first.user})"
        if n_events > 1:
            text += f", covering {n_events} events"
        return text + "."
