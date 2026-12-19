"""Read-only service layer for the Sentinel AI dashboard API (Person 11)."""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
from typing import Any, Dict, Iterable, Optional

from core.shared_state import parse_timestamp


def serialize(value: Any) -> Any:
    """Convert repository records and SharedState schemas into JSON-safe values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return serialize(value.to_dict())
    if is_dataclass(value):
        return serialize(asdict(value))
    if isinstance(value, dict):
        return {str(k): serialize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [serialize(v) for v in value]
    return str(value)


class DashboardService:
    """Small adapter: routes do not issue SQL and only use Person 10's repository."""

    def __init__(self, repository: Any):
        self.repo = repository

    def serialize_rows(self, rows):
        return serialize(rows)

    def stats(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        stats = self.repo.get_statistics(run_id=run_id)
        # Keep the existing repository fields and add UI-friendly aliases.
        stats = dict(stats)
        stats.setdefault("total_incidents", stats.get("incidents", 0))
        stats.setdefault("detected_threats", stats.get("detections", 0))
        stats.setdefault("critical_alerts", 0)
        stats.setdefault("resolved_incidents", 0)
        if run_id is None:
            alerts = self.repo.list_alerts(severity="critical", limit=1_000_000)
            incidents = self.repo.list_incidents(triage_status="resolved", limit=1_000_000)
        else:
            alerts = self.repo.list_alerts(run_id=run_id, severity="critical", limit=1_000_000)
            incidents = self.repo.list_incidents(run_id=run_id, triage_status="resolved", limit=1_000_000)
        stats["critical_alerts"] = len(alerts)
        stats["resolved_incidents"] = len(incidents)
        return serialize(stats)

    def list_runs(self, limit: int = 50, offset: int = 0):
        return serialize(self.repo.list_runs(limit=limit, offset=offset))

    def get_run(self, run_id: str):
        for run in self.repo.list_runs(limit=10000):
            if run.get("run_id") == run_id:
                return serialize(run)
        return None

    def list_incidents(self, **filters):
        return serialize(self.repo.list_incidents(**filters))

    def incident_detail(self, incident_id: str, run_id: Optional[str] = None):
        if run_id:
            return serialize(self.repo.get_incident_detail(run_id, incident_id))
        # IDs are scoped to a run. Search runs newest-first instead of assuming global uniqueness.
        for run in self.repo.list_runs(limit=10000):
            detail = self.repo.get_incident_detail(run["run_id"], incident_id)
            if detail is not None:
                return serialize(detail)
        return None

    def campaigns(self, run_id: str, window_seconds: int):
        """Group a run's incidents: same attack type and same source (or target), with no gap
        larger than the correlation window. A display aggregate; stored incidents are unchanged."""
        total = 1_000_000
        events = {e["event_id"]: e for e in serialize(self.repo.list_events(run_id, limit=total))}
        groups = {}
        for inc in serialize(self.repo.list_incidents(run_id=run_id, limit=total)):
            detail = self.repo.get_detection(run_id, inc["detection_id"])
            seeds = [events[i] for i in (detail.event_ids if detail else []) if i in events]
            if not seeds:
                continue
            first = min(seeds, key=lambda e: parse_timestamp(e["timestamp"]))
            if first.get("src_ip"):
                entity = first["src_ip"]
            elif first.get("dst_ip"):
                entity = "to " + first["dst_ip"]
            elif first.get("dst_port") is not None:
                entity = f"port {first['dst_port']}"
            else:
                entity = "unknown"
            groups.setdefault((inc["attack_type"], entity), []).append(
                (parse_timestamp(first["timestamp"]), first["timestamp"], inc))

        out = []
        for (attack, entity), rows in groups.items():
            rows.sort(key=lambda r: (r[0], r[2]["incident_id"]))
            chunks = [[rows[0]]]
            for row in rows[1:]:
                if (row[0] - chunks[-1][-1][0]).total_seconds() <= window_seconds:
                    chunks[-1].append(row)
                else:
                    chunks.append([row])
            for chunk in chunks:
                top = max((r[2] for r in chunk), key=lambda i: i.get("risk_score") or 0)
                out.append({"attack_type": attack, "entity": entity, "incidents": len(chunk),
                            "incident_ids": [r[2]["incident_id"] for r in chunk],
                            "max_risk_score": top.get("risk_score") or 0, "severity": top.get("severity") or "info",
                            "first_seen": chunk[0][1], "last_seen": chunk[-1][1]})
        return sorted(out, key=lambda c: (-c["max_risk_score"], -c["incidents"], c["first_seen"]))

    def list_alerts(self, **filters):
        return serialize(self.repo.list_alerts(**filters))

    def list_investigations(self, run_id: Optional[str], limit: int, offset: int):
        if run_id:
            return serialize(self.repo.list_investigations(run_id, limit=limit, offset=offset))
        rows = []
        for run in self.repo.list_runs(limit=1000):
            rows.extend(serialize(self.repo.list_investigations(run["run_id"], limit=offset + limit, offset=0)))
        return rows[offset:offset + limit]

    def list_responses(self, **filters):
        return serialize(self.repo.list_responses(**filters))

    def list_events(self, run_id: Optional[str], limit: int, offset: int, **filters):
        if run_id:
            return serialize(self.repo.list_events(run_id, limit=limit, offset=offset, **filters))
        rows = []
        for run in self.repo.list_runs(limit=1000):
            rows.extend(serialize(self.repo.list_events(run["run_id"], limit=offset + limit, offset=0, **filters)))
        return rows[offset:offset + limit]

    def list_detections(self, run_id: Optional[str], limit: int, offset: int, **filters):
        if run_id:
            return serialize(self.repo.list_detections(run_id, limit=limit, offset=offset, **filters))
        rows = []
        for run in self.repo.list_runs(limit=1000):
            rows.extend(serialize(self.repo.list_detections(run["run_id"], limit=offset + limit, offset=0, **filters)))
        return rows[offset:offset + limit]

    def report(self, run_id: str):
        return serialize(self.repo.get_final_report(run_id))
