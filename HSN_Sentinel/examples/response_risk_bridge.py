"""OPTIONAL integration adapter, not part of Person 8's approved agent.
Use only if team approves this temporary risk policy. Unknown asset criticality,
IOC reputation, event volume and recurrence use neutral 0.5, not measured facts.
Replace with the team's RiskAgent when available.
"""
from core.shared_state import (AgentName, BaseAgent, RiskAssessment, Severity, ErrorCode)
from agents.response_agent.responder import stable_id

class TemporaryRiskAgent(BaseAgent):
    name = AgentName.RISK
    def process(self, state):
        cfg = self.config.risk
        investigations = {i.detection_id:i for i in state.investigations}
        rows = []
        for d in state.detections:
            i = investigations.get(d.detection_id)
            if i is None:
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR, 'Missing investigation for '+d.detection_id, recoverable=True)
            assets = set(i.affected_hosts if i else [])
            ids = set(d.event_ids) | set(i.related_event_ids if i else [])
            for e in state.events:
                if e.event_id in ids:
                    assets.update(x for x in (e.host,e.dst_ip) if x)
            factors = {'detection_confidence':d.confidence, 'asset_criticality':1.0 if assets.intersection(cfg.critical_assets) else 0.5,
                       'event_volume':0.5,'ioc_reputation':0.5,'recurrence':0.5}
            score = round(max(0,min(100,100*sum(cfg.weights[k]*v for k,v in factors.items()))),1)
            rows.append(RiskAssessment(detection_id=d.detection_id, investigation_id=i.investigation_id if i else None,
                risk_score=score,severity=Severity.from_score(score,cfg.severity_thresholds), factors=factors,
                assessment_id=stable_id('ra',state.run_id,d.detection_id), created_at=state.created_at,
                rationale='Temporary policy: detection confidence and configured critical assets; unmeasured factors are neutral.'))
        rows.sort(key=lambda r:(-r.risk_score,r.detection_id))
        for rank,r in enumerate(rows,1): r.rank=rank
        state.write_output(self.name,'risk_assessments',rows)
        state.metadata['risk.policy']='temporary_neutral_factors'
