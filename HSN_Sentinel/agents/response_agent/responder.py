"""Person 8: read approved risk/investigation records and propose actions only."""
from collections import Counter
from hashlib import sha256
from html import escape
import json
from pathlib import Path
from core.shared_state import (AgentName, BaseAgent, AgentFailure, ErrorCode,
    ActionType, ActionStatus, ResponseAction, Report, Severity, AttackType)
from .response_rules import RULES, APPROVAL_REQUIRED, PRIORITY


def stable_id(prefix, *parts):
    return prefix + '-' + sha256(json.dumps(parts).encode()).hexdigest()[:20]


class ResponseAgent(BaseAgent):
    name = AgentName.RESPONSE

    def process(self, state):
        cfg = self.config
        if cfg.response.auto_execute:
            raise AgentFailure(ErrorCode.CONFIG_ERROR, 'Automatic execution is forbidden.')
        if cfg.response.max_actions_per_assessment < 1 or not cfg.response.report_formats or set(cfg.response.report_formats) - {'json','markdown','html'}:
            raise AgentFailure(ErrorCode.CONFIG_ERROR, 'Invalid response configuration.')
        detections = {d.detection_id: d for d in state.detections}
        investigations = {i.detection_id: i for i in state.investigations}
        events = {e.event_id: e for e in state.events}
        actions, approval, incidents, findings = [], {}, [], []
        counts = Counter()
        for risk in sorted(state.risk_assessments, key=lambda r: (-r.risk_score, r.detection_id)):
            d = detections.get(risk.detection_id)
            if d is None:
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR, f'Missing detection: {risk.detection_id}', recoverable=True)
                continue
            inv = investigations.get(d.detection_id)
            if inv is None or (risk.investigation_id and risk.investigation_id != inv.investigation_id):
                state.add_error(self.name, ErrorCode.VALIDATION_ERROR, f'Missing or mismatched investigation: {d.detection_id}', recoverable=True)
                inv = None
            severity = Severity.from_score(risk.risk_score, cfg.risk.severity_thresholds)
            counts[severity.value] += 1
            seed = [events[eid] for eid in d.event_ids if eid in events]
            related = [events[eid] for eid in (inv.related_event_ids if inv else []) if eid in events]
            # Prefer seed evidence for attribution; correlated events can be incidental.
            def values(attr, rows):
                return sorted({getattr(e, attr) for e in rows if getattr(e, attr)})
            targets = {'source': values('src_ip', seed), 'destination': values('dst_ip', seed),
                       'host': values('host', seed), 'user': values('user', seed)}
            targets['any'] = sorted(set(sum(targets.values(), [])))
            candidates = []
            rules = RULES[d.attack_type] if inv and related else RULES[AttackType.UNKNOWN]
            for order, (kind, category, reason) in enumerate(rules):
                if kind in APPROVAL_REQUIRED and severity not in (Severity.HIGH, Severity.CRITICAL):
                    continue
                for target in ([''] if category == 'none' else targets[category]):
                    candidates.append((order, kind, target, reason))
            if not candidates:
                candidates = [(0, ActionType.NO_ACTION, '', 'No verified target is available; an analyst must review the evidence before containment.')]
            selected = []
            # Prefer one recommendation per rule before repeating it for another target.
            candidates.sort(key=lambda c: (c[0], c[2]))
            for _, kind, target, reason in candidates[:cfg.response.max_actions_per_assessment]:
                aid = stable_id('act', state.run_id, risk.assessment_id, kind.value, target)
                required = kind in APPROVAL_REQUIRED
                rationale = f'{reason} Severity: {severity.value}; risk score: {risk.risk_score:g}/100. Human approval required: {str(required).lower()}.'
                action = ResponseAction(assessment_id=risk.assessment_id, action_type=kind, target=target,
                    rationale=rationale, action_id=aid, priority=PRIORITY[severity], automated=False,
                    status=ActionStatus.PROPOSED, created_at=state.created_at)
                actions.append(action); selected.append(aid); approval[aid] = required
            evidence = list(inv.findings) if inv else []
            findings.extend(evidence)
            incidents.append({'assessment_id':risk.assessment_id, 'detection_id':d.detection_id,
                'investigation_id':inv.investigation_id if inv else None, 'attack_type':d.attack_type.value,
                'severity':severity.value, 'risk_score':risk.risk_score, 'related_event_ids':[e.event_id for e in related],
                'findings':evidence, 'action_ids':selected})
        actions.sort(key=lambda a: a.priority)
        state.metadata['response.human_approval_required'] = approval
        state.metadata['response.incidents'] = incidents
        state.metadata['response.mode'] = 'recommendation_only'
        totals = {'events':len(state.events), 'detections':len(state.detections), 'investigations':len(state.investigations), 'responses':len(actions)}
        report = Report(run_id=state.run_id, title='Sentinel AI Response Report',
            summary=f'{len(incidents)} assessed incidents; {len(actions)} proposed actions. No actions executed.',
            report_id=stable_id('rep', state.run_id), generated_at=state.created_at,
            totals=totals, severity_counts=dict(counts), top_findings=list(dict.fromkeys(findings)))
        self._write_reports(report, actions, approval, incidents, state)
        state.write_output(self.name, 'responses', actions)
        state.write_output(self.name, 'report', report)

    def _write_reports(self, report, actions, approval, incidents, state):
        root = self.config.resolve_path(self.config.paths.reports_dir).resolve()
        folder = (root / state.run_id).resolve()
        if folder.parent != root or not state.run_id or Path(state.run_id).name != state.run_id:
            raise AgentFailure(ErrorCode.INVALID_INPUT, 'Invalid run ID for report path.')
        formats = set(self.config.response.report_formats)
        extensions = {'json':'json','markdown':'md','html':'html'}
        def payload():
            return {**report.to_dict(), 'mode':'recommendation_only', 'incidents':incidents,
                    'responses':[{**a.to_dict(), 'requires_human_approval':approval[a.action_id]} for a in actions]}
        for fmt in ('markdown','html','json'):
            if fmt not in formats: continue
            path = folder / ('report.' + extensions[fmt])
            try:
                folder.mkdir(parents=True, exist_ok=True)
                if path.resolve().parent != folder:
                    raise OSError('Unsafe report path')
                report.output_paths[fmt] = str(path)
                data = json.dumps(payload(), indent=2, ensure_ascii=False)
                if fmt == 'json': content = data
                elif fmt == 'markdown':
                    content = '# Sentinel AI Response Report\n\n' + report.summary + '\n\n```json\n' + data.replace('`', '\\u0060') + '\n```\n'
                else: content = '<!doctype html><meta charset="utf-8"><title>Sentinel AI Response Report</title><h1>Sentinel AI Response Report</h1><pre>' + escape(data) + '</pre>'
                path.write_text(content, encoding='utf-8')
            except OSError as exc:
                report.output_paths.pop(fmt, None)
                if fmt == 'json': raise AgentFailure(ErrorCode.IO_ERROR, str(exc)) from exc
                state.add_error(self.name, ErrorCode.IO_ERROR, str(exc), recoverable=True)
