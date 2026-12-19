"""
database/repository.py  --  SentinelRepository: every read/write the rest of the system needs.

OWNER: Person 10 (Database / Persistence Engineer).

The repository is the ONLY place that contains SQL for Sentinel AI data.  `app/` (Flask) and the
orchestrator call these methods; they never touch sqlite3 directly.

Conventions
    add_*        insert one record; DuplicateRecordError if the key exists, IntegrityViolationError if a
                 parent is missing or a rule is broken.
    get_*        return the object, or None when it does not exist.
    list_*       return a list (possibly empty); optional filters + limit/offset.
    update_*     only for analyst-workflow fields; RecordNotFoundError when the row does not exist.
    delete_*     return True/False; deleting a parent cascades to its children (see README).
    save_state   persist a WHOLE SharedState atomically (all-or-nothing);  load_state is its inverse.

Returned objects are the approved core schemas (LogEvent, Detection, Investigation, RiskAssessment,
ResponseAction, Report) plus AlertRecord / IncidentRecord from models.py.  Agent outputs (events,
detections, investigations, risk assessments) are append-only: they can be added and deleted but never
edited.  Only triage_status/notes, response status and the event label can be updated.

Mapping of the Person-10 brief to the architecture
    network events           -> LogEvent          -> table events
    security alerts          -> AlertRecord       -> table alerts        (state.metadata["detection.alerts"])
    investigation reports    -> Investigation     -> tables investigations (+ investigation_events,
                                                     timeline_entries, iocs)
    response recommendations -> ResponseAction    -> table response_actions
    final incidents          -> IncidentRecord    -> tables incidents (+ incident_events)
                                                     (state.metadata["supervisor.incidents"])
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from core.shared_state import (
    SCHEMA_VERSION, ActionStatus, ActionType, AgentError, AgentRunRecord, AttackType, Detection, IOCType,
    Investigation, LogEvent, PipelineStage, Report, ResponseAction, RiskAssessment, Severity, SharedState,
    SourceType, ValidationError, new_id, parse_timestamp, utc_now_iso,
)

from . import models as m
from .db import Database, DuplicateRecordError, RecordNotFoundError
from .models import AlertRecord, IncidentRecord, TriageStatus

JSONDict = Dict[str, Any]


def _val(x: Any) -> Any:
    return x.value if isinstance(x, Enum) else x


def _enum_value(enum_cls: Any, value: Any, name: str) -> str:
    return m._enum(enum_cls, value, name).value


def _page(limit: Optional[int], offset: int) -> Tuple[str, List[int]]:
    if limit is not None and (not isinstance(limit, int) or limit < 0):
        raise ValidationError(f"limit must be a non-negative integer, got {limit!r}")
    if not isinstance(offset, int) or offset < 0:
        raise ValidationError(f"offset must be a non-negative integer, got {offset!r}")
    if limit is None and offset == 0:
        return "", []
    return " LIMIT ? OFFSET ?", [-1 if limit is None else limit, offset]


def _where(clauses: List[str]) -> str:
    return (" WHERE " + " AND ".join(clauses)) if clauses else ""


def _epoch(value: str) -> float:
    return parse_timestamp(value).timestamp()


class SentinelRepository:
    """CRUD + whole-run persistence on top of a Database."""

    def __init__(self, db: Database) -> None:
        self.db = db

    # ======================================================================= #
    # internal helpers
    # ======================================================================= #
    def _next_seq(self, table: str, run_id: str) -> int:
        return int(self.db.scalar(f"SELECT COALESCE(MAX(seq), -1) + 1 FROM {table} WHERE run_id = ?", (run_id,)))

    def _insert(self, table: str, row: Dict[str, Any], *, or_ignore: bool = False) -> None:
        if "seq" in row and row["seq"] is None:
            row = {**row, "seq": self._next_seq(table, row["run_id"])}
        cols = ", ".join(row)
        marks = ", ".join(f":{k}" for k in row)
        verb = "INSERT OR IGNORE" if or_ignore else "INSERT"
        self.db.execute(f"{verb} INTO {table} ({cols}) VALUES ({marks})", row)

    def _bulk(self, table: str, rows: List[Dict[str, Any]], *, or_ignore: bool = False) -> int:
        if not rows:
            return 0
        cols = ", ".join(rows[0])
        marks = ", ".join(f":{k}" for k in rows[0])
        verb = "INSERT OR IGNORE" if or_ignore else "INSERT"
        self.db.executemany(f"{verb} INTO {table} ({cols}) VALUES ({marks})", rows)
        return len(rows)

    def _require_run(self, run_id: str) -> None:
        if not self.run_exists(run_id):
            raise RecordNotFoundError(f"run {run_id!r} does not exist; call create_run() or save_state() first")

    def _children(self, table: str, run_id: str, key_col: str, key: Optional[str] = None
                  ) -> Dict[str, List[Any]]:
        """Child rows of a run grouped by their parent id, in `position` order."""
        sql = f"SELECT * FROM {table} WHERE run_id = ?"
        params: List[Any] = [run_id]
        if key is not None:
            sql += f" AND {key_col} = ?"
            params.append(key)
        sql += f" ORDER BY {key_col}, position, rowid"
        grouped: Dict[str, List[Any]] = {}
        for row in self.db.query_all(sql, params):
            grouped.setdefault(row[key_col], []).append(row)
        return grouped

    def _update(self, table: str, keys: Dict[str, Any], changes: Dict[str, Any], what: str) -> None:
        sets = ", ".join(f"{c} = :set_{c}" for c in changes)
        cond = " AND ".join(f"{c} = :key_{c}" for c in keys)
        params = {**{f"set_{c}": v for c, v in changes.items()}, **{f"key_{c}": v for c, v in keys.items()}}
        if self.db.execute(f"UPDATE {table} SET {sets} WHERE {cond}", params) == 0:
            raise RecordNotFoundError(f"{what} not found: " + ", ".join(f"{k}={v!r}" for k, v in keys.items()))

    # ======================================================================= #
    # RUNS
    # ======================================================================= #
    def create_run(self, run_id: Optional[str] = None, *, created_at: Optional[str] = None,
                   stage: Union[PipelineStage, str] = PipelineStage.CREATED, source_type: str = "auto",
                   source_path: Optional[str] = None, options: Optional[JSONDict] = None,
                   schema_version: str = SCHEMA_VERSION) -> str:
        """Create an empty run so events/detections/... can be added one by one. Returns the run_id."""
        run_id = run_id or new_id("run")
        created_at = created_at or utc_now_iso()
        parse_timestamp(created_at)
        self._insert("runs", {
            "run_id": run_id, "schema_version": schema_version, "created_at": created_at,
            "stage": _enum_value(PipelineStage, stage, "stage"),
            "source_type": _enum_value(SourceType, source_type, "source_type"),
            "source_path": source_path, "raw_record_count": 0, "raw_options_json": m.dumps(options or {}),
            "workflow_status": None, "saved_at": utc_now_iso()})
        return run_id

    def update_run(self, run_id: str, *, stage: Union[PipelineStage, str, None] = None,
                   workflow_status: Optional[str] = None) -> None:
        changes: Dict[str, Any] = {}
        if stage is not None:
            changes["stage"] = _enum_value(PipelineStage, stage, "stage")
        if workflow_status is not None:
            changes["workflow_status"] = workflow_status
        if not changes:
            return
        self._update("runs", {"run_id": run_id}, changes, "run")

    def run_exists(self, run_id: str) -> bool:
        return self.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)) is not None

    _RUN_SELECT = (
        "SELECT runs.*, "
        "(SELECT COUNT(*) FROM events           e WHERE e.run_id = runs.run_id) AS events, "
        "(SELECT COUNT(*) FROM detections       d WHERE d.run_id = runs.run_id) AS detections, "
        "(SELECT COUNT(*) FROM alerts           a WHERE a.run_id = runs.run_id) AS alerts, "
        "(SELECT COUNT(*) FROM investigations   i WHERE i.run_id = runs.run_id) AS investigations, "
        "(SELECT COUNT(*) FROM risk_assessments r WHERE r.run_id = runs.run_id) AS risk_assessments, "
        "(SELECT COUNT(*) FROM response_actions x WHERE x.run_id = runs.run_id) AS responses, "
        "(SELECT COUNT(*) FROM incidents        n WHERE n.run_id = runs.run_id) AS incidents, "
        "(SELECT COUNT(*) FROM agent_errors     g WHERE g.run_id = runs.run_id) AS error_count, "
        "(SELECT COUNT(*) FROM reports          p WHERE p.run_id = runs.run_id) AS has_report "
        "FROM runs")

    @staticmethod
    def _run_dict(row: Any) -> JSONDict:
        d = dict(row)
        d["options"] = m.loads(d.pop("raw_options_json"), {})
        d["has_report"] = bool(d["has_report"])
        return d

    def get_run(self, run_id: str) -> Optional[JSONDict]:
        """Run header + counts of everything stored for it (no heavy data)."""
        row = self.db.query_one(self._RUN_SELECT + " WHERE runs.run_id = ?", (run_id,))
        return None if row is None else self._run_dict(row)

    def list_runs(self, *, stage: Union[PipelineStage, str, None] = None, limit: Optional[int] = None,
                  offset: int = 0) -> List[JSONDict]:
        """Newest run first."""
        clauses, params = [], []
        if stage is not None:
            clauses.append("runs.stage = ?")
            params.append(_enum_value(PipelineStage, stage, "stage"))
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(self._RUN_SELECT + _where(clauses) +
                                 " ORDER BY runs.created_at DESC, runs.run_id" + page_sql, params + page_params)
        return [self._run_dict(r) for r in rows]

    def delete_run(self, run_id: str) -> bool:
        """Delete a run and EVERYTHING that belongs to it (cascade)."""
        return self.db.execute("DELETE FROM runs WHERE run_id = ?", (run_id,)) > 0

    def get_run_metadata(self, run_id: str) -> Optional[JSONDict]:
        row = self.db.query_one("SELECT metadata_json FROM run_metadata WHERE run_id = ?", (run_id,))
        return None if row is None else m.loads(row["metadata_json"], {})

    def get_final_report(self, run_id: str) -> Optional[JSONDict]:
        """The Supervisor's comprehensive report (state.metadata["supervisor.final_report"]), if it ran."""
        meta = self.get_run_metadata(run_id) or {}
        return meta.get("supervisor.final_report")

    # ======================================================================= #
    # WHOLE-STATE persistence
    # ======================================================================= #
    def save_state(self, state: SharedState, *, replace: bool = True) -> Dict[str, int]:
        """Store one complete pipeline run atomically and return how many rows were written per table.

        Reads, in addition to the 6 SharedState lists/report, two metadata keys written by teammates:
            state.metadata["detection.alerts"]     (Person 6)  -> alerts table
            state.metadata["supervisor.incidents"] (Person 9)  -> incidents table
        If the run already exists it is replaced (replace=True) or DuplicateRecordError is raised.
        Any failure (e.g. a detection that references an unknown event) rolls the WHOLE run back.
        """
        run_id = state.run_id
        meta = state.metadata or {}
        # Parse teammates' dicts BEFORE touching the database so a bad dict fails fast and cleanly.
        alerts = [AlertRecord.from_dict(a) for a in (meta.get("detection.alerts") or [])]
        incidents = [IncidentRecord.from_dict(i) for i in (meta.get("supervisor.incidents") or [])]
        workflow = meta.get("supervisor.workflow_status")
        counts: Dict[str, int] = {}
        with self.db.transaction():
            if self.run_exists(run_id):
                if not replace:
                    raise DuplicateRecordError(f"run {run_id!r} already exists (use replace=True to overwrite)")
                self.db.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))   # cascades to every child
            self._insert("runs", m.run_row(state, workflow if isinstance(workflow, str) else None))
            self._insert("run_metadata", {"run_id": run_id, "metadata_json": m.dumps(meta)})

            counts["events"] = self._bulk("events", [m.event_to_row(run_id, e, i)
                                                     for i, e in enumerate(state.events)])
            counts["detections"] = self._bulk("detections", [m.detection_to_row(run_id, d, i)
                                                             for i, d in enumerate(state.detections)])
            self._bulk("detection_events",
                       [{"run_id": run_id, "detection_id": d.detection_id, "event_id": eid, "position": p}
                        for d in state.detections for p, eid in enumerate(d.event_ids)], or_ignore=True)
            counts["alerts"] = self._bulk("alerts", [m.alert_to_row(run_id, a, i) for i, a in enumerate(alerts)])

            counts["investigations"] = self._bulk(
                "investigations", [m.investigation_to_row(run_id, v, i) for i, v in enumerate(state.investigations)])
            self._bulk("investigation_events",
                       [{"run_id": run_id, "investigation_id": v.investigation_id, "event_id": eid, "position": p}
                        for v in state.investigations for p, eid in enumerate(v.related_event_ids)], or_ignore=True)
            self._bulk("timeline_entries", [r for v in state.investigations
                                            for r in m.timeline_to_rows(run_id, v.investigation_id, v.timeline)])
            counts["iocs"] = self._bulk("iocs", [r for v in state.investigations
                                                 for r in m.iocs_to_rows(run_id, v.investigation_id, v.iocs)])

            counts["risk_assessments"] = self._bulk(
                "risk_assessments", [m.risk_to_row(run_id, r, i) for i, r in enumerate(state.risk_assessments)])
            counts["responses"] = self._bulk(
                "response_actions", [m.response_to_row(run_id, a, i) for i, a in enumerate(state.responses)])
            if state.report is not None:
                self._insert("reports", m.report_to_row(run_id, state.report))
            counts["reports"] = 1 if state.report is not None else 0

            counts["incidents"] = self._bulk("incidents", [m.incident_to_row(run_id, x, i)
                                                           for i, x in enumerate(incidents)])
            self._bulk("incident_events", [r for x in incidents for r in m.incident_event_rows(run_id, x)],
                       or_ignore=True)

            counts["agent_runs"] = self._bulk("agent_runs", [m.agent_run_to_row(run_id, i, r)
                                                             for i, r in enumerate(state.run_log)])
            counts["errors"] = self._bulk("agent_errors", [m.agent_error_to_row(run_id, i, e)
                                                           for i, e in enumerate(state.errors)])
        return counts

    def load_state(self, run_id: str) -> Optional[SharedState]:
        """Rebuild the SharedState of a stored run (what `app/` passes to templates via to_dict()).

        Everything round-trips exactly EXCEPT `raw_input.records`: the raw records are not duplicated in the
        database (each one is already stored, normalized, in `events`), so they come back as an empty list.
        """
        row = self.db.query_one("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        if row is None:
            return None
        meta = self.get_run_metadata(run_id) or {}
        return SharedState(
            run_id=run_id, schema_version=row["schema_version"], created_at=row["created_at"],
            stage=row["stage"], raw_input=m.raw_input_from_row(row),
            events=self.list_events(run_id), detections=self.list_detections(run_id),
            investigations=self.list_investigations(run_id),
            risk_assessments=self.list_risk_assessments(run_id, order_by="seq"),
            responses=self.list_responses(run_id=run_id, order_by="seq"),
            report=self.get_report(run_id), errors=self.list_errors(run_id),
            run_log=self.list_agent_runs(run_id), metadata=meta)

    # ======================================================================= #
    # EVENTS (network / log events)
    # ======================================================================= #
    def add_event(self, run_id: str, event: LogEvent) -> LogEvent:
        self._require_run(run_id)
        self._insert("events", m.event_to_row(run_id, event, None))
        return event

    def add_events(self, run_id: str, events: Sequence[LogEvent]) -> int:
        """Bulk insert in one transaction (all-or-nothing). Returns the number of rows."""
        self._require_run(run_id)
        with self.db.transaction():
            start = self._next_seq("events", run_id)
            return self._bulk("events", [m.event_to_row(run_id, e, start + i) for i, e in enumerate(events)])

    def get_event(self, run_id: str, event_id: str) -> Optional[LogEvent]:
        row = self.db.query_one("SELECT * FROM events WHERE run_id = ? AND event_id = ?", (run_id, event_id))
        return None if row is None else m.row_to_event(row)

    @staticmethod
    def _event_where(run_id: str, src_ip: Optional[str], dst_ip: Optional[str], user: Optional[str],
                     host: Optional[str], event_type: Optional[str], label: Optional[str],
                     start: Optional[str], end: Optional[str]) -> Tuple[str, List[Any]]:
        clauses, params = ["run_id = ?"], [run_id]
        for column, value in (("src_ip", src_ip), ("dst_ip", dst_ip), ("user", user), ("host", host),
                              ("event_type", event_type), ("label", label)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if start is not None:
            clauses.append("timestamp_epoch >= ?")
            params.append(_epoch(start))
        if end is not None:
            clauses.append("timestamp_epoch <= ?")
            params.append(_epoch(end))
        return _where(clauses), params

    def list_events(self, run_id: str, *, src_ip: Optional[str] = None, dst_ip: Optional[str] = None,
                    user: Optional[str] = None, host: Optional[str] = None, event_type: Optional[str] = None,
                    label: Optional[str] = None, start: Optional[str] = None, end: Optional[str] = None,
                    order_by_time: bool = False, limit: Optional[int] = None, offset: int = 0) -> List[LogEvent]:
        """Events of a run in the order the Ingestion agent produced them (or by time with order_by_time).
        `start`/`end` are inclusive ISO-8601 timestamps."""
        where, params = self._event_where(run_id, src_ip, dst_ip, user, host, event_type, label, start, end)
        order = "timestamp_epoch, event_id" if order_by_time else "seq, event_id"
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(f"SELECT * FROM events{where} ORDER BY {order}{page_sql}", params + page_params)
        return [m.row_to_event(r) for r in rows]

    def count_events(self, run_id: str, *, src_ip: Optional[str] = None, dst_ip: Optional[str] = None,
                     user: Optional[str] = None, host: Optional[str] = None, event_type: Optional[str] = None,
                     label: Optional[str] = None, start: Optional[str] = None, end: Optional[str] = None) -> int:
        where, params = self._event_where(run_id, src_ip, dst_ip, user, host, event_type, label, start, end)
        return int(self.db.scalar(f"SELECT COUNT(*) FROM events{where}", params))

    def update_event_label(self, run_id: str, event_id: str, label: Optional[str]) -> LogEvent:
        """Analyst re-labelling (ground truth). The only editable event field."""
        self._update("events", {"run_id": run_id, "event_id": event_id}, {"label": label}, "event")
        return self.get_event(run_id, event_id)  # type: ignore[return-value]

    def delete_event(self, run_id: str, event_id: str) -> bool:
        """Refused (IntegrityViolationError) while a detection/investigation/incident still references it."""
        return self.db.execute("DELETE FROM events WHERE run_id = ? AND event_id = ?", (run_id, event_id)) > 0

    # ======================================================================= #
    # DETECTIONS
    # ======================================================================= #
    def add_detection(self, run_id: str, detection: Detection) -> Detection:
        self._require_run(run_id)
        with self.db.transaction():
            self._insert("detections", m.detection_to_row(run_id, detection, None))
            self._bulk("detection_events",
                       [{"run_id": run_id, "detection_id": detection.detection_id, "event_id": eid, "position": p}
                        for p, eid in enumerate(detection.event_ids)], or_ignore=True)
        return detection

    def get_detection(self, run_id: str, detection_id: str) -> Optional[Detection]:
        row = self.db.query_one("SELECT * FROM detections WHERE run_id = ? AND detection_id = ?",
                                (run_id, detection_id))
        if row is None:
            return None
        links = self._children("detection_events", run_id, "detection_id", detection_id)
        return m.row_to_detection(row, [r["event_id"] for r in links.get(detection_id, [])])

    def list_detections(self, run_id: str, *, attack_type: Union[AttackType, str, None] = None,
                        min_confidence: Optional[float] = None, limit: Optional[int] = None,
                        offset: int = 0) -> List[Detection]:
        clauses, params = ["run_id = ?"], [run_id]
        if attack_type is not None:
            clauses.append("attack_type = ?")
            params.append(_enum_value(AttackType, attack_type, "attack_type"))
        if min_confidence is not None:
            clauses.append("confidence >= ?")
            params.append(min_confidence)
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(f"SELECT * FROM detections{_where(clauses)} ORDER BY seq, detection_id{page_sql}",
                                 params + page_params)
        links = self._children("detection_events", run_id, "detection_id")
        return [m.row_to_detection(r, [x["event_id"] for x in links.get(r["detection_id"], [])]) for r in rows]

    def delete_detection(self, run_id: str, detection_id: str) -> bool:
        """Also deletes its alert, investigation, risk assessment, response actions and incident (cascade)."""
        return self.db.execute("DELETE FROM detections WHERE run_id = ? AND detection_id = ?",
                               (run_id, detection_id)) > 0

    # ======================================================================= #
    # ALERTS (security alerts)
    # ======================================================================= #
    def add_alert(self, run_id: str, alert: Union[AlertRecord, Mapping[str, Any]]) -> AlertRecord:
        """Accepts an AlertRecord or Person 6's alert dict."""
        record = alert if isinstance(alert, AlertRecord) else AlertRecord.from_dict(alert)
        self._require_run(run_id)
        self._insert("alerts", m.alert_to_row(run_id, record, None))
        return record

    def get_alert(self, run_id: str, alert_id: str) -> Optional[AlertRecord]:
        row = self.db.query_one("SELECT * FROM alerts WHERE run_id = ? AND alert_id = ?", (run_id, alert_id))
        return None if row is None else m.row_to_alert(row)

    def get_alert_for_detection(self, run_id: str, detection_id: str) -> Optional[AlertRecord]:
        row = self.db.query_one("SELECT * FROM alerts WHERE run_id = ? AND detection_id = ?", (run_id, detection_id))
        return None if row is None else m.row_to_alert(row)

    def list_alerts(self, run_id: Optional[str] = None, *, severity: Union[Severity, str, None] = None,
                    attack_type: Union[AttackType, str, None] = None,
                    triage_status: Union[TriageStatus, str, None] = None, src_ip: Optional[str] = None,
                    limit: Optional[int] = None, offset: int = 0) -> List[AlertRecord]:
        """Most severe first, then newest. run_id=None searches every run."""
        clauses: List[str] = []
        params: List[Any] = []
        for column, value in (("run_id", run_id), ("src_ip", src_ip)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        for column, enum_cls, value in (("severity", Severity, severity), ("attack_type", AttackType, attack_type),
                                        ("triage_status", TriageStatus, triage_status)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(_enum_value(enum_cls, value, column))
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(
            f"SELECT * FROM alerts{_where(clauses)} ORDER BY {m.SEVERITY_ORDER_SQL} DESC, detected_at DESC, "
            f"run_id, alert_id{page_sql}", params + page_params)
        return [m.row_to_alert(r) for r in rows]

    def update_alert_triage(self, run_id: str, alert_id: str, triage_status: Union[TriageStatus, str],
                            notes: Optional[str] = None) -> AlertRecord:
        changes: Dict[str, Any] = {"triage_status": _enum_value(TriageStatus, triage_status, "triage_status"),
                                   "updated_at": utc_now_iso()}
        if notes is not None:
            changes["notes"] = notes
        self._update("alerts", {"run_id": run_id, "alert_id": alert_id}, changes, "alert")
        return self.get_alert(run_id, alert_id)  # type: ignore[return-value]

    def delete_alert(self, run_id: str, alert_id: str) -> bool:
        return self.db.execute("DELETE FROM alerts WHERE run_id = ? AND alert_id = ?", (run_id, alert_id)) > 0

    # ======================================================================= #
    # INVESTIGATIONS (investigation reports)
    # ======================================================================= #
    def add_investigation(self, run_id: str, inv: Investigation) -> Investigation:
        """Stores the report plus its related events, timeline and IOCs in one transaction."""
        self._require_run(run_id)
        with self.db.transaction():
            self._insert("investigations", m.investigation_to_row(run_id, inv, None))
            self._bulk("investigation_events",
                       [{"run_id": run_id, "investigation_id": inv.investigation_id, "event_id": eid, "position": p}
                        for p, eid in enumerate(inv.related_event_ids)], or_ignore=True)
            self._bulk("timeline_entries", m.timeline_to_rows(run_id, inv.investigation_id, inv.timeline))
            self._bulk("iocs", m.iocs_to_rows(run_id, inv.investigation_id, inv.iocs))
        return inv

    def _hydrate_investigations(self, run_id: str, rows: Sequence[Any], key: Optional[str] = None
                                ) -> List[Investigation]:
        related = self._children("investigation_events", run_id, "investigation_id", key)
        timeline = self._children("timeline_entries", run_id, "investigation_id", key)
        iocs = self._children("iocs", run_id, "investigation_id", key)
        out = []
        for r in rows:
            iid = r["investigation_id"]
            out.append(m.row_to_investigation(r, [x["event_id"] for x in related.get(iid, [])],
                                              timeline.get(iid, []), iocs.get(iid, [])))
        return out

    def get_investigation(self, run_id: str, investigation_id: str) -> Optional[Investigation]:
        row = self.db.query_one("SELECT * FROM investigations WHERE run_id = ? AND investigation_id = ?",
                                (run_id, investigation_id))
        return None if row is None else self._hydrate_investigations(run_id, [row], investigation_id)[0]

    def get_investigation_for_detection(self, run_id: str, detection_id: str) -> Optional[Investigation]:
        row = self.db.query_one("SELECT * FROM investigations WHERE run_id = ? AND detection_id = ?",
                                (run_id, detection_id))
        return None if row is None else self._hydrate_investigations(run_id, [row], row["investigation_id"])[0]

    def list_investigations(self, run_id: str, *, limit: Optional[int] = None, offset: int = 0
                            ) -> List[Investigation]:
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(f"SELECT * FROM investigations WHERE run_id = ? ORDER BY seq, investigation_id"
                                 f"{page_sql}", [run_id] + page_params)
        return self._hydrate_investigations(run_id, rows)

    def delete_investigation(self, run_id: str, investigation_id: str) -> bool:
        """Cascades to its related events / timeline / IOCs; refused while a risk assessment or incident uses it."""
        return self.db.execute("DELETE FROM investigations WHERE run_id = ? AND investigation_id = ?",
                               (run_id, investigation_id)) > 0

    def find_iocs(self, value: Optional[str] = None, *, ioc_type: Optional[str] = None,
                  run_id: Optional[str] = None, limit: Optional[int] = None) -> List[JSONDict]:
        """Cross-run IOC lookup ("have we seen 203.0.113.50 before?"). Uses idx_iocs_value / idx_iocs_type_value."""
        clauses, params = [], []
        if value is not None:
            clauses.append("o.value = ?")
            params.append(value)
        if ioc_type is not None:
            clauses.append("o.ioc_type = ?")
            params.append(_enum_value(IOCType, ioc_type, "ioc_type"))
        if run_id is not None:
            clauses.append("o.run_id = ?")
            params.append(run_id)
        page_sql, page_params = _page(limit, 0)
        rows = self.db.query_all(
            "SELECT o.run_id, o.investigation_id, i.detection_id, o.ioc_type, o.value, o.context "
            "FROM iocs o JOIN investigations i ON i.run_id = o.run_id AND i.investigation_id = o.investigation_id"
            f"{_where(clauses)} ORDER BY o.run_id, o.investigation_id, o.position{page_sql}", params + page_params)
        return [dict(r) for r in rows]

    # ======================================================================= #
    # RISK ASSESSMENTS
    # ======================================================================= #
    def add_risk_assessment(self, run_id: str, ra: RiskAssessment) -> RiskAssessment:
        self._require_run(run_id)
        self._insert("risk_assessments", m.risk_to_row(run_id, ra, None))
        return ra

    def get_risk_assessment(self, run_id: str, assessment_id: str) -> Optional[RiskAssessment]:
        row = self.db.query_one("SELECT * FROM risk_assessments WHERE run_id = ? AND assessment_id = ?",
                                (run_id, assessment_id))
        return None if row is None else m.row_to_risk(row)

    def get_risk_assessment_for_detection(self, run_id: str, detection_id: str) -> Optional[RiskAssessment]:
        row = self.db.query_one("SELECT * FROM risk_assessments WHERE run_id = ? AND detection_id = ?",
                                (run_id, detection_id))
        return None if row is None else m.row_to_risk(row)

    _RISK_ORDER = {"seq": "seq, assessment_id", "rank": "(rank = 0), rank, assessment_id",
                   "score": "risk_score DESC, assessment_id"}

    def list_risk_assessments(self, run_id: str, *, severity: Union[Severity, str, None] = None,
                              min_score: Optional[float] = None, order_by: str = "rank",
                              limit: Optional[int] = None, offset: int = 0) -> List[RiskAssessment]:
        """order_by: 'rank' (1 = highest risk, unranked last), 'score' (highest first) or 'seq' (agent order)."""
        if order_by not in self._RISK_ORDER:
            raise ValidationError(f"order_by must be one of {sorted(self._RISK_ORDER)}, got {order_by!r}")
        clauses, params = ["run_id = ?"], [run_id]
        if severity is not None:
            clauses.append("severity = ?")
            params.append(_enum_value(Severity, severity, "severity"))
        if min_score is not None:
            clauses.append("risk_score >= ?")
            params.append(min_score)
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(f"SELECT * FROM risk_assessments{_where(clauses)} "
                                 f"ORDER BY {self._RISK_ORDER[order_by]}{page_sql}", params + page_params)
        return [m.row_to_risk(r) for r in rows]

    def delete_risk_assessment(self, run_id: str, assessment_id: str) -> bool:
        """Cascades to its response actions; refused while an incident references it."""
        return self.db.execute("DELETE FROM risk_assessments WHERE run_id = ? AND assessment_id = ?",
                               (run_id, assessment_id)) > 0

    # ======================================================================= #
    # RESPONSE ACTIONS (recommendations)
    # ======================================================================= #
    def add_response(self, run_id: str, action: ResponseAction) -> ResponseAction:
        self._require_run(run_id)
        self._insert("response_actions", m.response_to_row(run_id, action, None))
        return action

    def get_response(self, run_id: str, action_id: str) -> Optional[ResponseAction]:
        row = self.db.query_one("SELECT * FROM response_actions WHERE run_id = ? AND action_id = ?",
                                (run_id, action_id))
        return None if row is None else m.row_to_response(row)

    def list_responses(self, run_id: Optional[str] = None, *, assessment_id: Optional[str] = None,
                       status: Union[ActionStatus, str, None] = None,
                       action_type: Union[ActionType, str, None] = None, target: Optional[str] = None,
                       max_priority: Optional[int] = None, order_by: str = "priority",
                       limit: Optional[int] = None, offset: int = 0) -> List[ResponseAction]:
        """order_by 'priority' (1 = urgent first) or 'seq' (agent order). run_id=None searches every run."""
        if order_by not in ("priority", "seq"):
            raise ValidationError(f"order_by must be 'priority' or 'seq', got {order_by!r}")
        clauses: List[str] = []
        params: List[Any] = []
        for column, value in (("run_id", run_id), ("assessment_id", assessment_id), ("target", target)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        for column, enum_cls, value in (("status", ActionStatus, status), ("action_type", ActionType, action_type)):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(_enum_value(enum_cls, value, column))
        if max_priority is not None:
            clauses.append("priority <= ?")
            params.append(max_priority)
        order = "priority, run_id, seq" if order_by == "priority" else "run_id, seq"
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(f"SELECT * FROM response_actions{_where(clauses)} ORDER BY {order}, action_id"
                                 f"{page_sql}", params + page_params)
        return [m.row_to_response(r) for r in rows]

    def update_response_status(self, run_id: str, action_id: str, status: Union[ActionStatus, str]) -> ResponseAction:
        """Human decision on a recommendation (approved / rejected / executed-by-a-human).
        `automated` can never become true (CHECK constraint): Sentinel AI only recommends."""
        self._update("response_actions", {"run_id": run_id, "action_id": action_id},
                     {"status": _enum_value(ActionStatus, status, "status"), "updated_at": utc_now_iso()}, "response action")
        return self.get_response(run_id, action_id)  # type: ignore[return-value]

    def delete_response(self, run_id: str, action_id: str) -> bool:
        return self.db.execute("DELETE FROM response_actions WHERE run_id = ? AND action_id = ?",
                               (run_id, action_id)) > 0

    # ======================================================================= #
    # REPORT (Response agent's report; exactly one per run)
    # ======================================================================= #
    def save_report(self, run_id: str, report: Report) -> Report:
        """Insert or replace the run's report."""
        self._require_run(run_id)
        row = m.report_to_row(run_id, report)
        cols = ", ".join(row)
        marks = ", ".join(f":{k}" for k in row)
        updates = ", ".join(f"{k} = excluded.{k}" for k in row if k != "run_id")
        self.db.execute(f"INSERT INTO reports ({cols}) VALUES ({marks}) ON CONFLICT(run_id) DO UPDATE SET {updates}", row)
        return report

    def get_report(self, run_id: str) -> Optional[Report]:
        row = self.db.query_one("SELECT * FROM reports WHERE run_id = ?", (run_id,))
        return None if row is None else m.row_to_report(row)

    def delete_report(self, run_id: str) -> bool:
        return self.db.execute("DELETE FROM reports WHERE run_id = ?", (run_id,)) > 0

    # ======================================================================= #
    # INCIDENTS (final incidents)
    # ======================================================================= #
    def add_incident(self, run_id: str, incident: Union[IncidentRecord, Mapping[str, Any]]) -> IncidentRecord:
        """Accepts an IncidentRecord or Person 9's incident dict. Also links the incident to its events."""
        record = incident if isinstance(incident, IncidentRecord) else IncidentRecord.from_dict(incident)
        self._require_run(run_id)
        with self.db.transaction():
            self._insert("incidents", m.incident_to_row(run_id, record, None))
            self._bulk("incident_events", m.incident_event_rows(run_id, record), or_ignore=True)
        return record

    def get_incident(self, run_id: str, incident_id: str) -> Optional[IncidentRecord]:
        row = self.db.query_one("SELECT * FROM incidents WHERE run_id = ? AND incident_id = ?", (run_id, incident_id))
        return None if row is None else m.row_to_incident(row)

    def list_incidents(self, run_id: Optional[str] = None, *, severity: Union[Severity, str, None] = None,
                       attack_type: Union[AttackType, str, None] = None,
                       triage_status: Union[TriageStatus, str, None] = None, min_risk_score: Optional[float] = None,
                       event_id: Optional[str] = None, limit: Optional[int] = None, offset: int = 0
                       ) -> List[IncidentRecord]:
        """Highest risk first (unassessed last). `event_id` returns the incidents that involve that event."""
        clauses: List[str] = []
        params: List[Any] = []
        if run_id is not None:
            clauses.append("incidents.run_id = ?")
            params.append(run_id)
        for column, enum_cls, value in (("severity", Severity, severity), ("attack_type", AttackType, attack_type),
                                        ("triage_status", TriageStatus, triage_status)):
            if value is not None:
                clauses.append(f"incidents.{column} = ?")
                params.append(_enum_value(enum_cls, value, column))
        if min_risk_score is not None:
            clauses.append("incidents.risk_score >= ?")
            params.append(min_risk_score)
        if event_id is not None:
            clauses.append("EXISTS (SELECT 1 FROM incident_events ie WHERE ie.run_id = incidents.run_id "
                           "AND ie.incident_id = incidents.incident_id AND ie.event_id = ?)")
            params.append(event_id)
        page_sql, page_params = _page(limit, offset)
        rows = self.db.query_all(
            f"SELECT incidents.* FROM incidents{_where(clauses)} ORDER BY (incidents.risk_score IS NULL), "
            f"incidents.risk_score DESC, incidents.run_id, incidents.seq{page_sql}", params + page_params)
        return [m.row_to_incident(r) for r in rows]

    def update_incident_triage(self, run_id: str, incident_id: str, triage_status: Union[TriageStatus, str],
                               notes: Optional[str] = None) -> IncidentRecord:
        changes: Dict[str, Any] = {"triage_status": _enum_value(TriageStatus, triage_status, "triage_status"),
                                   "updated_at": utc_now_iso()}
        if notes is not None:
            changes["notes"] = notes
        self._update("incidents", {"run_id": run_id, "incident_id": incident_id}, changes, "incident")
        return self.get_incident(run_id, incident_id)  # type: ignore[return-value]

    def delete_incident(self, run_id: str, incident_id: str) -> bool:
        return self.db.execute("DELETE FROM incidents WHERE run_id = ? AND incident_id = ?",
                               (run_id, incident_id)) > 0

    def get_incident_detail(self, run_id: str, incident_id: str) -> Optional[JSONDict]:
        """The incident with everything it is linked to, as plain dicts (ready for JSON / templates):
        detection, alert, investigation, risk assessment, response actions and the involved events."""
        incident = self.get_incident(run_id, incident_id)
        if incident is None:
            return None
        assessment = (self.get_risk_assessment(run_id, incident.assessment_id) if incident.assessment_id else None)
        investigation = (self.get_investigation(run_id, incident.investigation_id)
                         if incident.investigation_id else None)
        detection = self.get_detection(run_id, incident.detection_id)
        alert = self.get_alert_for_detection(run_id, incident.detection_id)
        actions = (self.list_responses(run_id=run_id, assessment_id=incident.assessment_id)
                   if incident.assessment_id else [])
        link_rows = self.db.query_all(
            "SELECT e.* FROM incident_events ie JOIN events e ON e.run_id = ie.run_id AND e.event_id = ie.event_id "
            "WHERE ie.run_id = ? AND ie.incident_id = ? ORDER BY e.timestamp_epoch, e.seq", (run_id, incident_id))
        return {
            "incident": incident.to_dict(),
            "detection": detection.to_dict() if detection else None,
            "alert": alert.to_dict() if alert else None,
            "investigation": investigation.to_dict() if investigation else None,
            "risk_assessment": assessment.to_dict() if assessment else None,
            "responses": [a.to_dict() for a in actions],
            "events": [m.row_to_event(r).to_dict() for r in link_rows],
        }

    # ======================================================================= #
    # PIPELINE LOG
    # ======================================================================= #
    def list_agent_runs(self, run_id: str) -> List[AgentRunRecord]:
        rows = self.db.query_all("SELECT * FROM agent_runs WHERE run_id = ? ORDER BY seq", (run_id,))
        return [m.row_to_agent_run(r) for r in rows]

    def list_errors(self, run_id: str, *, code: Optional[str] = None) -> List[AgentError]:
        clauses, params = ["run_id = ?"], [run_id]
        if code is not None:
            clauses.append("code = ?")
            params.append(_val(code))
        rows = self.db.query_all(f"SELECT * FROM agent_errors{_where(clauses)} ORDER BY seq", params)
        return [m.row_to_agent_error(r) for r in rows]

    # ======================================================================= #
    # STATISTICS (dashboard)
    # ======================================================================= #
    def get_statistics(self, run_id: Optional[str] = None) -> JSONDict:
        """Counts and breakdowns for a dashboard; run_id=None aggregates every stored run."""
        scope, params = ("WHERE run_id = ?", [run_id]) if run_id else ("", [])

        def count(table: str) -> int:
            return int(self.db.scalar(f"SELECT COUNT(*) FROM {table} {scope}", params))

        def group(table: str, column: str, null_label: Optional[str] = None) -> Dict[str, int]:
            expr = f"COALESCE({column}, '{null_label}')" if null_label else column
            rows = self.db.query_all(
                f"SELECT {expr} AS k, COUNT(*) AS n FROM {table} {scope} GROUP BY k ORDER BY n DESC, k", params)
            return {r["k"]: r["n"] for r in rows}

        top_ips = self.db.query_all(
            f"SELECT src_ip, COUNT(*) AS n FROM events {scope}{' AND' if scope else 'WHERE'} src_ip IS NOT NULL "
            "GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT 5", params)
        return {
            "runs": count("runs") if run_id is None else int(self.run_exists(run_id)),
            "events": count("events"), "detections": count("detections"), "alerts": count("alerts"),
            "investigations": count("investigations"), "risk_assessments": count("risk_assessments"),
            "responses": count("response_actions"), "incidents": count("incidents"),
            "incidents_by_severity": group("incidents", "severity", "unassessed"),
            "detections_by_attack_type": group("detections", "attack_type"),
            "alerts_by_triage_status": group("alerts", "triage_status"),
            "responses_by_status": group("response_actions", "status"),
            "responses_by_action_type": group("response_actions", "action_type"),
            "top_source_ips": {r["src_ip"]: r["n"] for r in top_ips},
        }
