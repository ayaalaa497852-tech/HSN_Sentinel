"""
database/sample_data.py  --  Sample records for the Sentinel AI database (demo + tests).

OWNER: Person 10 (Database / Persistence Engineer).

Everything is built from the architect's deterministic mock scenario (core.shared_state.make_mock_state):
an SSH brute-force from 203.0.113.50 against srv-01 followed by a successful login.  Two things the mock does not
contain are added here, with EXACTLY the shape the teammates' agents produce:
    * state.metadata["detection.alerts"]      (Person 6, AlertGenerator)   one alert per detection
    * state.metadata["supervisor.incidents"]  (Person 9, SupervisorAgent)  one final incident per detection

Command line (run from the project root):
    python -m database.sample_data                                   # prints a summary
    python -m database.sample_data --db data/sentinel_sample.db --dump docs/sample_database_records.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.shared_state import AgentName, Detection, Severity, SharedState, make_mock_state

from .db import Database
from .models import TABLE_NAMES
from .repository import SentinelRepository

SAMPLE_RUN_ID = "run-mock00000001"
SECOND_RUN_ID = "run-sample0000002"


def _alert_dict(state: SharedState, det: Detection) -> Dict[str, Any]:
    """Same keys as Person 6's SecurityAlert.to_dict()."""
    events = sorted((e for e in state.events if e.event_id in det.event_ids), key=lambda e: (e.timestamp, e.event_id))
    first = events[0]
    severity = Severity.from_score(100.0 * det.confidence)
    title = det.attack_type.value.replace("_", " ").capitalize() + " attempt"
    return {
        "alert_id": "alr-" + det.detection_id[4:], "detection_id": det.detection_id, "event_ids": list(det.event_ids),
        "attack_type": det.attack_type.value, "severity": severity.value, "confidence": det.confidence,
        "anomaly_score": det.anomaly_score, "title": title,
        "summary": (f"{title} detected ({severity.value} severity, {det.confidence:.0%} confidence) "
                    f"from {first.src_ip} to {first.dst_ip}:{first.dst_port} over {first.protocol} "
                    f"(user {first.user})."),
        "first_seen": events[0].timestamp, "last_seen": events[-1].timestamp, "src_ip": first.src_ip,
        "dst_ip": first.dst_ip, "src_port": first.src_port, "dst_port": first.dst_port,
        "protocol": first.protocol, "user": first.user, "host": first.host,
        "top_features": dict(sorted(det.explanation.items(), key=lambda kv: -kv[1])[:3]),
        "model_name": det.model_name, "model_version": det.model_version, "detected_at": det.detected_at,
        "severity_basis": "preliminary severity = Severity.from_score(100 * confidence, risk.severity_thresholds)",
        "schema_version": "1.0.0",
    }


def _incident_dict(state: SharedState, det: Detection) -> Dict[str, Any]:
    """Same keys as Person 9's SupervisorAgent._build_incidents() items."""
    inv = next((i for i in state.investigations if i.detection_id == det.detection_id), None)
    risk = next((r for r in state.risk_assessments if r.detection_id == det.detection_id), None)
    related = list(dict.fromkeys((inv.related_event_ids if inv else []) + det.event_ids))
    events = {e.event_id: e for e in state.events}
    actions = [a for a in state.responses if risk and a.assessment_id == risk.assessment_id]
    return {
        "incident_id": "incident-" + det.detection_id, "detection_id": det.detection_id,
        "investigation_id": inv.investigation_id if inv else None,
        "assessment_id": risk.assessment_id if risk else None, "attack_type": det.attack_type.value,
        "confidence": det.confidence, "anomaly_score": det.anomaly_score,
        "risk_score": risk.risk_score if risk else None, "severity": risk.severity.value if risk else None,
        "event_ids": list(det.event_ids), "related_event_ids": related,
        "event_trace": [{"event_id": i, "timestamp": events[i].timestamp, "source": events[i].source,
                         "event_type": events[i].event_type, "src_ip": events[i].src_ip,
                         "dst_ip": events[i].dst_ip, "host": events[i].host, "user": events[i].user}
                        for i in related],
        "investigation_summary": inv.summary if inv else None, "findings": list(inv.findings) if inv else [],
        "iocs": [o.to_dict() for o in inv.iocs] if inv else [], "tactics": list(inv.tactics) if inv else [],
        "techniques": list(inv.techniques) if inv else [],
        "response_recommendations": [a.to_dict() for a in actions],
        "status": "complete" if inv and risk else "incomplete",
    }


def build_sample_state(run_id: str = SAMPLE_RUN_ID) -> SharedState:
    """A complete, deterministic run: events, detections, alerts, investigations, risk, responses, report, incidents."""
    state = make_mock_state(run_id=run_id)          # up_to=None -> all five agents completed, with report
    detections = sorted(state.detections, key=lambda d: d.detection_id)
    state.metadata["detection.alerts"] = [_alert_dict(state, d) for d in detections]
    incidents: List[Dict[str, Any]] = [_incident_dict(state, d) for d in detections]
    state.metadata["supervisor.incidents"] = incidents
    state.metadata["supervisor.workflow_status"] = "completed"
    state.metadata["supervisor.final_report"] = {
        "report_type": "supervisor_security_report", "run_id": run_id,
        "summary": f"Analyzed {len(state.events)} events, identified {len(state.detections)} detections and "
                   f"correlated {len(incidents)} incidents. Workflow status: completed.",
        "totals": {"events": len(state.events), "detections": len(state.detections),
                   "incidents": len(incidents)}}
    return state


def seed_sample_database(db: Database, *, with_workflow_updates: bool = True) -> SentinelRepository:
    """Store two sample runs (same IDs inside, different run_id) so the layer can be explored right away.
    With `with_workflow_updates` an analyst acknowledges one alert and resolves one incident."""
    repo = SentinelRepository(db)
    repo.save_state(build_sample_state(SAMPLE_RUN_ID))
    repo.save_state(build_sample_state(SECOND_RUN_ID))
    if with_workflow_updates:
        repo.update_alert_triage(SAMPLE_RUN_ID, "alr-0001", "acknowledged", notes="Looking into the source IP.")
        repo.update_incident_triage(SAMPLE_RUN_ID, "incident-det-0001", "resolved", notes="Handled by SOC.")
        repo.update_response_status(SAMPLE_RUN_ID, "act-0001", "approved")
    return repo


def dump_sample_records(db: Database, rows_per_table: int = 2, run_id: str = SAMPLE_RUN_ID) -> Dict[str, Any]:
    """The first rows of every table (for documentation). JSON columns are expanded into real JSON."""
    out: Dict[str, Any] = {}
    for table in TABLE_NAMES:
        if table == "schema_meta":
            rows = db.query_all("SELECT * FROM schema_meta ORDER BY key")
        elif table == "runs":
            rows = db.query_all("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        else:
            order = {"timeline_entries": "entry_id", "iocs": "ioc_id"}.get(table, "seq" if table not in (
                "detection_events", "investigation_events", "incident_events", "run_metadata", "reports") else "rowid")
            rows = db.query_all(f"SELECT * FROM {table} WHERE run_id = ? ORDER BY {order} LIMIT {int(rows_per_table)}",
                                (run_id,))
        records = []
        for r in rows:
            rec: Dict[str, Any] = {}
            for key in r.keys():
                value = r[key]
                if key.endswith("_json") and isinstance(value, str):
                    value = json.loads(value)
                    if table == "run_metadata":
                        big = ("detection.alerts", "supervisor.incidents", "supervisor.final_report")
                        value = {k: ("<omitted: large JSON, same data as the alerts / incidents tables>"
                                     if k in big else v) for k, v in value.items()}
                rec[key] = value
            records.append(rec)
        if table == "schema_meta":
            total = int(db.scalar("SELECT COUNT(*) FROM schema_meta"))
        else:
            total = int(db.scalar(f"SELECT COUNT(*) FROM {table} WHERE run_id = ?", (run_id,)))
        out[table] = {"rows_in_run": total, "sample": records}
    return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Create a sample Sentinel AI database.")
    parser.add_argument("--db", default=":memory:", help="SQLite file to (re)create (default: in-memory)")
    parser.add_argument("--dump", default=None, help="write sample rows of every table to this JSON file")
    args = parser.parse_args(argv)
    if args.db != ":memory:" and Path(args.db).exists():
        Path(args.db).unlink()
        for suffix in ("-wal", "-shm"):
            Path(args.db + suffix).unlink(missing_ok=True)
    db = Database(args.db)
    seed_sample_database(db)
    print("rows per table:", json.dumps(db.table_counts()))
    if args.dump:
        Path(args.dump).parent.mkdir(parents=True, exist_ok=True)
        Path(args.dump).write_text(json.dumps(dump_sample_records(db), indent=2, ensure_ascii=False), encoding="utf-8")
        print("sample records written to", args.dump)
    if args.db != ":memory:":
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
