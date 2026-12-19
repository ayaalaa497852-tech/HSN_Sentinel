"""Sentinel AI Risk Agent (integration_contracts.md section 6).

risk_score = 100 * sum(weights[f] * factors[f]), clamped to [0, 100], 1 decimal.

Factor formulas (each in [0, 1]):
  detection_confidence  the detection's confidence.
  asset_criticality     1.0 if a related host or destination IP is in risk.critical_assets, else 0.5.
  event_volume          log(1 + related events) / log(1 + 20), capped at 1.
  ioc_reputation        1.0 if a related IP is in investigation.watchlist_ips; 0.0 if IPs were observed
                        and none is listed (and a watchlist exists); 0.5 when it cannot be judged.
  recurrence            (detections sharing this source IP - 1) / 9, capped at 1; 0.5 when the
                        event has no source IP (unknown, not zero).
"""
import math
from collections import Counter
from hashlib import sha256

from config import RISK_FACTORS
from core.shared_state import (AgentName, BaseAgent, ErrorCode, RiskAssessment, Severity)


class RiskAgent(BaseAgent):
    name = AgentName.RISK

    def process(self, state):
        cfg = self.config.risk
        watch = set(self.config.investigation.watchlist_ips)
        events = {e.event_id: e for e in state.events}
        investigations = {i.detection_id: i for i in state.investigations}

        def source_of(detection):
            return next((events[i].src_ip for i in detection.event_ids if i in events and events[i].src_ip), None)

        sources = Counter(s for s in map(source_of, state.detections) if s)
        rows = []
        for d in state.detections:
            inv = investigations.get(d.detection_id)
            if inv is None:
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR,
                                f"Missing investigation for {d.detection_id}", recoverable=True)
            ids = set(d.event_ids) | set(inv.related_event_ids if inv else [])
            related = [events[i] for i in ids if i in events]
            assets = {x for e in related for x in (e.host, e.dst_ip) if x}
            ips = {x for e in related for x in (e.src_ip, e.dst_ip) if x}
            source = source_of(d)
            factors = {
                "detection_confidence": float(d.confidence),
                "asset_criticality": 1.0 if assets.intersection(cfg.critical_assets) else 0.5,
                "event_volume": min(1.0, math.log1p(len(related)) / math.log1p(20)),
                "ioc_reputation": 1.0 if ips & watch else (0.0 if ips and watch else 0.5),
                "recurrence": min(1.0, (sources[source] - 1) / 9) if source else 0.5,
            }
            factors = {k: round(min(1.0, max(0.0, factors[k])), 4) for k in RISK_FACTORS}
            score = round(min(100.0, max(0.0, 100 * sum(cfg.weights[k] * v for k, v in factors.items()))), 1)
            top = sorted(factors, key=lambda k: (-cfg.weights[k] * factors[k], k))[:2]
            rows.append(RiskAssessment(
                detection_id=d.detection_id,
                investigation_id=inv.investigation_id if inv else None,
                risk_score=score,
                severity=Severity.from_score(score, cfg.severity_thresholds),
                factors=factors,
                assessment_id="ra-" + sha256(f"{state.run_id}|{d.detection_id}".encode()).hexdigest()[:20],
                rationale="Main contributors: " + ", ".join(f"{k}={factors[k]:g}" for k in top) + ".",
            ))
        rows.sort(key=lambda r: (-r.risk_score, r.detection_id))
        for rank, row in enumerate(rows, 1):
            row.rank = rank
        state.write_output(self.name, "risk_assessments", rows)
