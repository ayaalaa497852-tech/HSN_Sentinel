"""
database/models.py  --  Sentinel AI persistence models: SQL schema + row <-> object mappers.

OWNER: Person 10 (Database / Persistence Engineer).

What lives here
    1. DB_SCHEMA_VERSION, TABLE_NAMES            version of the *database* layout and the list of tables
    2. TriageStatus, Completeness                persistence-only vocabularies (analyst workflow)
    3. SCHEMA_STATEMENTS / INDEX_STATEMENTS      the CREATE TABLE / CREATE INDEX statements (the schema)
    4. AlertRecord, IncidentRecord               the two stored entities that have NO class in core/shared_state.py
    5. *_to_row / row_to_*                       pure functions that convert core schema objects <-> SQL rows

Design rules (they follow the approved architecture)
    * Every table is keyed by (run_id, <entity>_id).  IDs are only guaranteed unique INSIDE one run
      (architecture.md section 8, invariant I1), and mock IDs such as "evt-0001" repeat across runs.
    * Foreign keys mirror the cross-agent invariants I3-I9 of integration_contracts.md section 9.
    * Lists/dicts that are never queried (features, explanation, factors ...) are stored as JSON text.
    * Enum columns have NO CHECK constraint: new enum members are an allowed "minor" schema change
      (architecture.md section 10) and must not break an existing database file.  Values are already
      validated by the core schemas (or by AlertRecord / IncidentRecord) before they reach SQL.
    * Numeric ranges (confidence 0-1, risk_score 0-100, priority 1-5, ports 0-65535) ARE enforced by CHECKs.
    * `response_actions.automated` has CHECK (automated = 0): Sentinel AI only RECOMMENDS (decision D3).

Dependencies: Python >= 3.10 standard library + core.shared_state only.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional

from core.shared_state import (
    IOC, ActionStatus, ActionType, AgentError, AgentRunRecord, AttackType, Detection, Investigation,
    LogEvent, RawInput, Report, ResponseAction, RiskAssessment, Severity, TimelineEntry,
    ValidationError, parse_timestamp, utc_now_iso,
)

DB_SCHEMA_VERSION = 1          # bump when the SQL layout changes (see db.MIGRATIONS)


# --------------------------------------------------------------------------- #
# Persistence-only vocabularies
# --------------------------------------------------------------------------- #
class TriageStatus(str, Enum):
    """Analyst workflow state of an alert or an incident (not produced by any agent)."""
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Completeness(str, Enum):
    """Supervisor's own `status` of an incident: did it get both an investigation and a risk score?"""
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


def _in_list(enum_cls: Any) -> str:
    return ", ".join(f"'{m.value}'" for m in enum_cls)


# Severity ordering used by ORDER BY (higher number = more severe). Unknown/NULL -> 0.
SEVERITY_ORDER_SQL = ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                      "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END")


# --------------------------------------------------------------------------- #
# JSON helpers
# --------------------------------------------------------------------------- #
def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def loads(text: Optional[str], default: Any) -> Any:
    if text is None or text == "":
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return default


def _enum(enum_cls: Any, value: Any, name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in enum_cls)
        raise ValidationError(f"{name}={value!r} is invalid; allowed: {allowed}") from exc


def _check_range(name: str, value: Any, low: float, high: float) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not (low <= value <= high):
        raise ValidationError(f"{name}={value!r} must be a number in [{low}, {high}]")


# --------------------------------------------------------------------------- #
# Schema (DDL)
# --------------------------------------------------------------------------- #
_CASCADE_RUN = "REFERENCES runs(run_id) ON DELETE CASCADE"
_TRIAGE_CHECK = f"CHECK (triage_status IN ({_in_list(TriageStatus)}))"

SCHEMA_STATEMENTS: tuple = (
    # ---- bookkeeping -------------------------------------------------------------------------- #
    """CREATE TABLE IF NOT EXISTS schema_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    # ---- one row per pipeline run (== one SharedState) ---------------------------------------- #
    f"""CREATE TABLE IF NOT EXISTS runs (
        run_id           TEXT PRIMARY KEY,
        schema_version   TEXT NOT NULL,
        created_at       TEXT NOT NULL,
        stage            TEXT NOT NULL,
        source_type      TEXT NOT NULL DEFAULT 'auto',
        source_path      TEXT,
        raw_record_count INTEGER NOT NULL DEFAULT 0 CHECK (raw_record_count >= 0),
        raw_options_json TEXT NOT NULL DEFAULT '{{}}',
        workflow_status  TEXT,
        saved_at         TEXT NOT NULL
    )""",
    f"""CREATE TABLE IF NOT EXISTS run_metadata (
        run_id        TEXT PRIMARY KEY {_CASCADE_RUN},
        metadata_json TEXT NOT NULL DEFAULT '{{}}'
    )""",
    # ---- network events (Ingestion -> LogEvent) ----------------------------------------------- #
    f"""CREATE TABLE IF NOT EXISTS events (
        run_id          TEXT NOT NULL {_CASCADE_RUN},
        event_id        TEXT NOT NULL,
        seq             INTEGER NOT NULL DEFAULT 0,
        timestamp       TEXT NOT NULL,
        timestamp_epoch REAL NOT NULL,
        source          TEXT NOT NULL,
        event_type      TEXT NOT NULL DEFAULT 'unknown',
        src_ip          TEXT,
        dst_ip          TEXT,
        src_port        INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
        dst_port        INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
        protocol        TEXT,
        user            TEXT,
        host            TEXT,
        action          TEXT,
        status          TEXT,
        bytes_in        INTEGER NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
        bytes_out       INTEGER NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
        duration        REAL NOT NULL DEFAULT 0 CHECK (duration >= 0),
        label           TEXT,
        features_json   TEXT NOT NULL DEFAULT '{{}}',
        attributes_json TEXT NOT NULL DEFAULT '{{}}',
        raw             TEXT,
        PRIMARY KEY (run_id, event_id)
    )""",
    # ---- detections (Detection agent) --------------------------------------------------------- #
    f"""CREATE TABLE IF NOT EXISTS detections (
        run_id           TEXT NOT NULL {_CASCADE_RUN},
        detection_id     TEXT NOT NULL,
        seq              INTEGER NOT NULL DEFAULT 0,
        attack_type      TEXT NOT NULL,
        confidence       REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
        anomaly_score    REAL NOT NULL DEFAULT 0,
        model_name       TEXT NOT NULL DEFAULT '',
        model_version    TEXT NOT NULL DEFAULT '',
        detected_at      TEXT NOT NULL,
        explanation_json TEXT NOT NULL DEFAULT '{{}}',
        PRIMARY KEY (run_id, detection_id)
    )""",
    # many-to-many: a detection covers >= 1 events, an event may belong to several detections (I3)
    """CREATE TABLE IF NOT EXISTS detection_events (
        run_id       TEXT NOT NULL,
        detection_id TEXT NOT NULL,
        event_id     TEXT NOT NULL,
        position     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (run_id, detection_id, event_id),
        FOREIGN KEY (run_id, detection_id) REFERENCES detections(run_id, detection_id) ON DELETE CASCADE,
        FOREIGN KEY (run_id, event_id)     REFERENCES events(run_id, event_id)
    )""",
    # ---- security alerts (preliminary triage, one per detection; Person 6 AlertGenerator) ----- #
    f"""CREATE TABLE IF NOT EXISTS alerts (
        run_id            TEXT NOT NULL,
        alert_id          TEXT NOT NULL,
        seq               INTEGER NOT NULL DEFAULT 0,
        detection_id      TEXT NOT NULL,
        attack_type       TEXT NOT NULL,
        severity          TEXT NOT NULL,
        confidence        REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
        anomaly_score     REAL NOT NULL DEFAULT 0,
        title             TEXT NOT NULL,
        summary           TEXT NOT NULL,
        first_seen        TEXT NOT NULL,
        last_seen         TEXT NOT NULL,
        src_ip            TEXT,
        dst_ip            TEXT,
        src_port          INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
        dst_port          INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
        protocol          TEXT,
        user              TEXT,
        host              TEXT,
        event_ids_json    TEXT NOT NULL DEFAULT '[]',
        top_features_json TEXT NOT NULL DEFAULT '{{}}',
        model_name        TEXT NOT NULL DEFAULT '',
        model_version     TEXT NOT NULL DEFAULT '',
        detected_at       TEXT NOT NULL DEFAULT '',
        severity_basis    TEXT NOT NULL DEFAULT '',
        schema_version    TEXT NOT NULL DEFAULT '1.0.0',
        triage_status     TEXT NOT NULL DEFAULT 'open' {_TRIAGE_CHECK},
        notes             TEXT NOT NULL DEFAULT '',
        created_at        TEXT NOT NULL,
        updated_at        TEXT NOT NULL,
        PRIMARY KEY (run_id, alert_id),
        UNIQUE (run_id, detection_id),
        FOREIGN KEY (run_id, detection_id) REFERENCES detections(run_id, detection_id) ON DELETE CASCADE
    )""",
    # ---- investigation reports (Investigation agent) ------------------------------------------ #
    """CREATE TABLE IF NOT EXISTS investigations (
        run_id              TEXT NOT NULL,
        investigation_id    TEXT NOT NULL,
        seq                 INTEGER NOT NULL DEFAULT 0,
        detection_id        TEXT NOT NULL,
        summary             TEXT NOT NULL,
        confidence          REAL NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
        affected_hosts_json TEXT NOT NULL DEFAULT '[]',
        affected_users_json TEXT NOT NULL DEFAULT '[]',
        tactics_json        TEXT NOT NULL DEFAULT '[]',
        techniques_json     TEXT NOT NULL DEFAULT '[]',
        findings_json       TEXT NOT NULL DEFAULT '[]',
        created_at          TEXT NOT NULL,
        PRIMARY KEY (run_id, investigation_id),
        UNIQUE (run_id, detection_id),
        FOREIGN KEY (run_id, detection_id) REFERENCES detections(run_id, detection_id) ON DELETE CASCADE
    )""",
    # related events of an investigation (I5)
    """CREATE TABLE IF NOT EXISTS investigation_events (
        run_id           TEXT NOT NULL,
        investigation_id TEXT NOT NULL,
        event_id         TEXT NOT NULL,
        position         INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (run_id, investigation_id, event_id),
        FOREIGN KEY (run_id, investigation_id) REFERENCES investigations(run_id, investigation_id) ON DELETE CASCADE,
        FOREIGN KEY (run_id, event_id)         REFERENCES events(run_id, event_id)
    )""",
    # descriptive timeline (event_id is intentionally a soft reference, see README)
    """CREATE TABLE IF NOT EXISTS timeline_entries (
        entry_id         INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id           TEXT NOT NULL,
        investigation_id TEXT NOT NULL,
        position         INTEGER NOT NULL DEFAULT 0,
        timestamp        TEXT NOT NULL,
        event_id         TEXT NOT NULL,
        description      TEXT NOT NULL DEFAULT '',
        FOREIGN KEY (run_id, investigation_id) REFERENCES investigations(run_id, investigation_id) ON DELETE CASCADE
    )""",
    # indicators of compromise
    """CREATE TABLE IF NOT EXISTS iocs (
        ioc_id           INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id           TEXT NOT NULL,
        investigation_id TEXT NOT NULL,
        position         INTEGER NOT NULL DEFAULT 0,
        ioc_type         TEXT NOT NULL,
        value            TEXT NOT NULL,
        context          TEXT NOT NULL DEFAULT '',
        FOREIGN KEY (run_id, investigation_id) REFERENCES investigations(run_id, investigation_id) ON DELETE CASCADE
    )""",
    # ---- risk assessments (Risk agent) -------------------------------------------------------- #
    """CREATE TABLE IF NOT EXISTS risk_assessments (
        run_id           TEXT NOT NULL,
        assessment_id    TEXT NOT NULL,
        seq              INTEGER NOT NULL DEFAULT 0,
        detection_id     TEXT NOT NULL,
        investigation_id TEXT,
        risk_score       REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
        severity         TEXT NOT NULL,
        rank             INTEGER NOT NULL DEFAULT 0 CHECK (rank >= 0),
        factors_json     TEXT NOT NULL DEFAULT '{}',
        rationale        TEXT NOT NULL DEFAULT '',
        created_at       TEXT NOT NULL,
        PRIMARY KEY (run_id, assessment_id),
        UNIQUE (run_id, detection_id),
        FOREIGN KEY (run_id, detection_id)     REFERENCES detections(run_id, detection_id) ON DELETE CASCADE,
        FOREIGN KEY (run_id, investigation_id) REFERENCES investigations(run_id, investigation_id)
    )""",
    # ---- response recommendations (Response agent) -------------------------------------------- #
    """CREATE TABLE IF NOT EXISTS response_actions (
        run_id        TEXT NOT NULL,
        action_id     TEXT NOT NULL,
        seq           INTEGER NOT NULL DEFAULT 0,
        assessment_id TEXT NOT NULL,
        action_type   TEXT NOT NULL,
        target        TEXT NOT NULL DEFAULT '',
        rationale     TEXT NOT NULL DEFAULT '',
        priority      INTEGER NOT NULL DEFAULT 3 CHECK (priority BETWEEN 1 AND 5),
        automated     INTEGER NOT NULL DEFAULT 0 CHECK (automated = 0),
        status        TEXT NOT NULL DEFAULT 'proposed',
        created_at    TEXT NOT NULL,
        updated_at    TEXT NOT NULL,
        PRIMARY KEY (run_id, action_id),
        FOREIGN KEY (run_id, assessment_id) REFERENCES risk_assessments(run_id, assessment_id) ON DELETE CASCADE
    )""",
    # ---- the Response agent's report (exactly one per run, I9) -------------------------------- #
    f"""CREATE TABLE IF NOT EXISTS reports (
        run_id               TEXT PRIMARY KEY {_CASCADE_RUN},
        report_id            TEXT NOT NULL,
        title                TEXT NOT NULL,
        summary              TEXT NOT NULL,
        generated_at         TEXT NOT NULL,
        totals_json          TEXT NOT NULL DEFAULT '{{}}',
        severity_counts_json TEXT NOT NULL DEFAULT '{{}}',
        top_findings_json    TEXT NOT NULL DEFAULT '[]',
        output_paths_json    TEXT NOT NULL DEFAULT '{{}}'
    )""",
    # ---- final incidents (Supervisor agent: detection + investigation + risk + actions) ------- #
    f"""CREATE TABLE IF NOT EXISTS incidents (
        run_id                 TEXT NOT NULL,
        incident_id            TEXT NOT NULL,
        seq                    INTEGER NOT NULL DEFAULT 0,
        detection_id           TEXT NOT NULL,
        investigation_id       TEXT,
        assessment_id          TEXT,
        attack_type            TEXT NOT NULL,
        confidence             REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
        anomaly_score          REAL NOT NULL DEFAULT 0,
        risk_score             REAL CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
        severity               TEXT,
        event_ids_json         TEXT NOT NULL DEFAULT '[]',
        related_event_ids_json TEXT NOT NULL DEFAULT '[]',
        investigation_summary  TEXT,
        findings_json          TEXT NOT NULL DEFAULT '[]',
        iocs_json              TEXT NOT NULL DEFAULT '[]',
        tactics_json           TEXT NOT NULL DEFAULT '[]',
        techniques_json        TEXT NOT NULL DEFAULT '[]',
        completeness           TEXT NOT NULL DEFAULT 'complete'
                               CHECK (completeness IN ({_in_list(Completeness)})),
        triage_status          TEXT NOT NULL DEFAULT 'open' {_TRIAGE_CHECK},
        notes                  TEXT NOT NULL DEFAULT '',
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        PRIMARY KEY (run_id, incident_id),
        UNIQUE (run_id, detection_id),
        FOREIGN KEY (run_id, detection_id)     REFERENCES detections(run_id, detection_id) ON DELETE CASCADE,
        FOREIGN KEY (run_id, investigation_id) REFERENCES investigations(run_id, investigation_id),
        FOREIGN KEY (run_id, assessment_id)    REFERENCES risk_assessments(run_id, assessment_id)
    )""",
    """CREATE TABLE IF NOT EXISTS incident_events (
        run_id      TEXT NOT NULL,
        incident_id TEXT NOT NULL,
        event_id    TEXT NOT NULL,
        is_seed     INTEGER NOT NULL DEFAULT 0 CHECK (is_seed IN (0, 1)),
        PRIMARY KEY (run_id, incident_id, event_id),
        FOREIGN KEY (run_id, incident_id) REFERENCES incidents(run_id, incident_id) ON DELETE CASCADE,
        FOREIGN KEY (run_id, event_id)    REFERENCES events(run_id, event_id)
    )""",
    # ---- pipeline bookkeeping (SharedState.run_log / SharedState.errors) ---------------------- #
    f"""CREATE TABLE IF NOT EXISTS agent_runs (
        run_id      TEXT NOT NULL {_CASCADE_RUN},
        seq         INTEGER NOT NULL,
        agent       TEXT NOT NULL,
        status      TEXT NOT NULL,
        started_at  TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        duration_ms REAL NOT NULL DEFAULT 0,
        items_in    INTEGER NOT NULL DEFAULT 0,
        items_out   INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (run_id, seq)
    )""",
    f"""CREATE TABLE IF NOT EXISTS agent_errors (
        run_id       TEXT NOT NULL {_CASCADE_RUN},
        seq          INTEGER NOT NULL,
        agent        TEXT NOT NULL,
        code         TEXT NOT NULL,
        message      TEXT NOT NULL,
        recoverable  INTEGER NOT NULL DEFAULT 1 CHECK (recoverable IN (0, 1)),
        details_json TEXT NOT NULL DEFAULT '{{}}',
        timestamp    TEXT NOT NULL,
        PRIMARY KEY (run_id, seq)
    )""",
)

# Parent tables first; reverse this tuple to drop them.
TABLE_NAMES: tuple = (
    "schema_meta", "runs", "run_metadata", "events", "detections", "detection_events", "alerts",
    "investigations", "investigation_events", "timeline_entries", "iocs", "risk_assessments",
    "response_actions", "reports", "incidents", "incident_events", "agent_runs", "agent_errors",
)

INDEX_STATEMENTS: tuple = (
    # events: time-ordered scan inside a run + the lookups an analyst does (by IP, user, host, type)
    "CREATE INDEX IF NOT EXISTS idx_events_run_time   ON events(run_id, timestamp_epoch)",
    "CREATE INDEX IF NOT EXISTS idx_events_run_seq    ON events(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_events_src_ip     ON events(src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_events_dst_ip     ON events(dst_ip)",
    "CREATE INDEX IF NOT EXISTS idx_events_user       ON events(user)",
    "CREATE INDEX IF NOT EXISTS idx_events_host       ON events(host)",
    "CREATE INDEX IF NOT EXISTS idx_events_type       ON events(run_id, event_type)",
    # detections
    "CREATE INDEX IF NOT EXISTS idx_det_run_attack    ON detections(run_id, attack_type)",
    "CREATE INDEX IF NOT EXISTS idx_det_run_seq       ON detections(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_det_confidence    ON detections(confidence)",
    "CREATE INDEX IF NOT EXISTS idx_detev_event       ON detection_events(run_id, event_id)",
    # alerts
    "CREATE INDEX IF NOT EXISTS idx_alerts_run_sev    ON alerts(run_id, severity)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_triage     ON alerts(triage_status, severity)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip     ON alerts(src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_attack     ON alerts(attack_type)",
    # investigations / IOCs
    "CREATE INDEX IF NOT EXISTS idx_inv_run_seq       ON investigations(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_invev_event       ON investigation_events(run_id, event_id)",
    "CREATE INDEX IF NOT EXISTS idx_timeline_inv      ON timeline_entries(run_id, investigation_id, position)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_inv          ON iocs(run_id, investigation_id, position)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_value        ON iocs(value)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_type_value   ON iocs(ioc_type, value)",
    # risk
    "CREATE INDEX IF NOT EXISTS idx_risk_run_rank     ON risk_assessments(run_id, rank)",
    "CREATE INDEX IF NOT EXISTS idx_risk_run_seq      ON risk_assessments(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_risk_score        ON risk_assessments(risk_score)",
    "CREATE INDEX IF NOT EXISTS idx_risk_severity     ON risk_assessments(run_id, severity)",
    # response actions
    "CREATE INDEX IF NOT EXISTS idx_act_assessment    ON response_actions(run_id, assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_act_run_seq       ON response_actions(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_act_status        ON response_actions(status, priority)",
    "CREATE INDEX IF NOT EXISTS idx_act_type_target   ON response_actions(action_type, target)",
    # incidents
    "CREATE INDEX IF NOT EXISTS idx_inc_run_seq       ON incidents(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_inc_severity      ON incidents(severity, risk_score)",
    "CREATE INDEX IF NOT EXISTS idx_inc_triage        ON incidents(triage_status)",
    "CREATE INDEX IF NOT EXISTS idx_inc_attack        ON incidents(attack_type)",
    "CREATE INDEX IF NOT EXISTS idx_inc_assessment    ON incidents(run_id, assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_inc_investigation ON incidents(run_id, investigation_id)",
    "CREATE INDEX IF NOT EXISTS idx_incev_event       ON incident_events(run_id, event_id)",
    # runs
    "CREATE INDEX IF NOT EXISTS idx_runs_created      ON runs(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_runs_stage        ON runs(stage)",
    "CREATE INDEX IF NOT EXISTS idx_agent_errors_code ON agent_errors(run_id, code)",
)


# --------------------------------------------------------------------------- #
# Entities that have no class in core.shared_state: AlertRecord, IncidentRecord
# --------------------------------------------------------------------------- #
@dataclass
class AlertRecord:
    """A stored security alert (one per detection).  Mirrors Person 6's `SecurityAlert` dict
    (state.metadata["detection.alerts"]) plus the persistence-only fields triage_status/notes/..."""
    alert_id: str
    detection_id: str
    attack_type: AttackType
    severity: Severity
    confidence: float
    title: str
    summary: str
    first_seen: str
    last_seen: str
    event_ids: List[str] = field(default_factory=list)
    anomaly_score: float = 0.0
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
    severity_basis: str = ""
    schema_version: str = "1.0.0"
    triage_status: TriageStatus = TriageStatus.OPEN
    notes: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.alert_id or not self.detection_id:
            raise ValidationError("AlertRecord.alert_id and detection_id are required")
        self.attack_type = _enum(AttackType, self.attack_type, "attack_type")
        self.severity = _enum(Severity, self.severity, "severity")
        self.triage_status = _enum(TriageStatus, self.triage_status, "triage_status")
        _check_range("confidence", self.confidence, 0.0, 1.0)
        parse_timestamp(self.first_seen)
        parse_timestamp(self.last_seen)
        self.event_ids = list(self.event_ids)
        self.updated_at = self.updated_at or self.created_at

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            out[name] = value.value if isinstance(value, Enum) else value
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AlertRecord":
        """Accepts Person 6's alert dict (unknown keys are ignored)."""
        if not isinstance(data, Mapping):
            raise ValidationError(f"AlertRecord.from_dict expects a mapping, got {type(data).__name__}")
        kwargs = {k: data[k] for k in cls.__dataclass_fields__ if k in data and data[k] is not None}
        missing = [k for k in ("alert_id", "detection_id", "attack_type", "severity", "confidence",
                               "title", "summary", "first_seen", "last_seen") if k not in kwargs]
        if missing:
            raise ValidationError(f"alert is missing required keys: {missing}")
        return cls(**kwargs)


@dataclass
class IncidentRecord:
    """A stored final incident (Person 9's `supervisor.incidents` item): one detection + its
    investigation + risk assessment + the events involved.  Response actions are joined, not copied."""
    incident_id: str
    detection_id: str
    attack_type: AttackType
    confidence: float
    investigation_id: Optional[str] = None
    assessment_id: Optional[str] = None
    anomaly_score: float = 0.0
    risk_score: Optional[float] = None
    severity: Optional[Severity] = None          # None == "unassessed" (no risk assessment)
    event_ids: List[str] = field(default_factory=list)
    related_event_ids: List[str] = field(default_factory=list)
    investigation_summary: Optional[str] = None
    findings: List[str] = field(default_factory=list)
    iocs: List[Dict[str, Any]] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    completeness: Completeness = Completeness.COMPLETE      # supervisor's "status"
    triage_status: TriageStatus = TriageStatus.OPEN         # analyst workflow
    notes: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.incident_id or not self.detection_id:
            raise ValidationError("IncidentRecord.incident_id and detection_id are required")
        self.attack_type = _enum(AttackType, self.attack_type, "attack_type")
        if self.severity is not None:
            self.severity = _enum(Severity, self.severity, "severity")
        self.completeness = _enum(Completeness, self.completeness, "completeness")
        self.triage_status = _enum(TriageStatus, self.triage_status, "triage_status")
        _check_range("confidence", self.confidence, 0.0, 1.0)
        if self.risk_score is not None:
            _check_range("risk_score", self.risk_score, 0.0, 100.0)
        self.event_ids = list(self.event_ids)
        self.related_event_ids = list(self.related_event_ids)
        self.updated_at = self.updated_at or self.created_at

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            out[name] = value.value if isinstance(value, Enum) else value
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "IncidentRecord":
        """Accepts Person 9's incident dict. Its `status` ("complete"/"incomplete") becomes `completeness`;
        `event_trace` and `response_recommendations` are not copied (they are joined from other tables)."""
        if not isinstance(data, Mapping):
            raise ValidationError(f"IncidentRecord.from_dict expects a mapping, got {type(data).__name__}")
        kwargs = {k: data[k] for k in cls.__dataclass_fields__
                  if k in data and (data[k] is not None or k in ("severity", "risk_score", "investigation_id",
                                                                 "assessment_id", "investigation_summary"))}
        if "completeness" not in kwargs and data.get("status") in tuple(m.value for m in Completeness):
            kwargs["completeness"] = data["status"]
        missing = [k for k in ("incident_id", "detection_id", "attack_type", "confidence") if k not in kwargs]
        if missing:
            raise ValidationError(f"incident is missing required keys: {missing}")
        return cls(**kwargs)


# --------------------------------------------------------------------------- #
# Row mappers: core object -> dict of column values  /  sqlite row -> core object
# (`row` is a sqlite3.Row or any mapping with the column names)
# --------------------------------------------------------------------------- #
def run_row(state: Any, workflow_status: Optional[str]) -> Dict[str, Any]:
    raw: RawInput = state.raw_input
    return {
        "run_id": state.run_id, "schema_version": state.schema_version, "created_at": state.created_at,
        "stage": state.stage.value, "source_type": raw.source_type.value, "source_path": raw.path,
        "raw_record_count": len(raw.records), "raw_options_json": dumps(raw.options),
        "workflow_status": workflow_status, "saved_at": utc_now_iso(),
    }


def raw_input_from_row(row: Mapping[str, Any]) -> RawInput:
    """`records` are NOT stored (each record already lives, normalized, in `events`); it is returned empty."""
    return RawInput(source_type=row["source_type"], path=row["source_path"], records=[],
                    options=loads(row["raw_options_json"], {}))


def event_to_row(run_id: str, e: LogEvent, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "event_id": e.event_id, "seq": seq, "timestamp": e.timestamp,
        "timestamp_epoch": parse_timestamp(e.timestamp).timestamp(), "source": e.source,
        "event_type": e.event_type, "src_ip": e.src_ip, "dst_ip": e.dst_ip, "src_port": e.src_port,
        "dst_port": e.dst_port, "protocol": e.protocol, "user": e.user, "host": e.host, "action": e.action,
        "status": e.status, "bytes_in": e.bytes_in, "bytes_out": e.bytes_out, "duration": e.duration,
        "label": e.label, "features_json": dumps(e.features), "attributes_json": dumps(e.attributes),
        "raw": e.raw,
    }


def row_to_event(r: Mapping[str, Any]) -> LogEvent:
    return LogEvent(
        event_id=r["event_id"], timestamp=r["timestamp"], source=r["source"], event_type=r["event_type"],
        src_ip=r["src_ip"], dst_ip=r["dst_ip"], src_port=r["src_port"], dst_port=r["dst_port"],
        protocol=r["protocol"], user=r["user"], host=r["host"], action=r["action"], status=r["status"],
        bytes_in=r["bytes_in"], bytes_out=r["bytes_out"], duration=r["duration"], label=r["label"],
        features=loads(r["features_json"], {}), attributes=loads(r["attributes_json"], {}), raw=r["raw"])


def detection_to_row(run_id: str, d: Detection, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "detection_id": d.detection_id, "seq": seq, "attack_type": d.attack_type.value,
        "confidence": d.confidence, "anomaly_score": d.anomaly_score, "model_name": d.model_name,
        "model_version": d.model_version, "detected_at": d.detected_at,
        "explanation_json": dumps(d.explanation),
    }


def row_to_detection(r: Mapping[str, Any], event_ids: List[str]) -> Detection:
    return Detection(
        event_ids=event_ids, attack_type=r["attack_type"], confidence=r["confidence"],
        detection_id=r["detection_id"], anomaly_score=r["anomaly_score"], model_name=r["model_name"],
        model_version=r["model_version"], detected_at=r["detected_at"],
        explanation=loads(r["explanation_json"], {}))


def alert_to_row(run_id: str, a: AlertRecord, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "alert_id": a.alert_id, "seq": seq, "detection_id": a.detection_id,
        "attack_type": a.attack_type.value, "severity": a.severity.value, "confidence": a.confidence,
        "anomaly_score": a.anomaly_score, "title": a.title, "summary": a.summary,
        "first_seen": a.first_seen, "last_seen": a.last_seen, "src_ip": a.src_ip, "dst_ip": a.dst_ip,
        "src_port": a.src_port, "dst_port": a.dst_port, "protocol": a.protocol, "user": a.user,
        "host": a.host, "event_ids_json": dumps(a.event_ids), "top_features_json": dumps(a.top_features),
        "model_name": a.model_name, "model_version": a.model_version, "detected_at": a.detected_at,
        "severity_basis": a.severity_basis, "schema_version": a.schema_version,
        "triage_status": a.triage_status.value, "notes": a.notes, "created_at": a.created_at,
        "updated_at": a.updated_at,
    }


def row_to_alert(r: Mapping[str, Any]) -> AlertRecord:
    return AlertRecord(
        alert_id=r["alert_id"], detection_id=r["detection_id"], attack_type=r["attack_type"],
        severity=r["severity"], confidence=r["confidence"], title=r["title"], summary=r["summary"],
        first_seen=r["first_seen"], last_seen=r["last_seen"], event_ids=loads(r["event_ids_json"], []),
        anomaly_score=r["anomaly_score"], src_ip=r["src_ip"], dst_ip=r["dst_ip"], src_port=r["src_port"],
        dst_port=r["dst_port"], protocol=r["protocol"], user=r["user"], host=r["host"],
        top_features=loads(r["top_features_json"], {}), model_name=r["model_name"],
        model_version=r["model_version"], detected_at=r["detected_at"], severity_basis=r["severity_basis"],
        schema_version=r["schema_version"], triage_status=r["triage_status"], notes=r["notes"],
        created_at=r["created_at"], updated_at=r["updated_at"])


def investigation_to_row(run_id: str, inv: Investigation, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "investigation_id": inv.investigation_id, "seq": seq,
        "detection_id": inv.detection_id, "summary": inv.summary, "confidence": inv.confidence,
        "affected_hosts_json": dumps(inv.affected_hosts), "affected_users_json": dumps(inv.affected_users),
        "tactics_json": dumps(inv.tactics), "techniques_json": dumps(inv.techniques),
        "findings_json": dumps(inv.findings), "created_at": inv.created_at,
    }


def timeline_to_rows(run_id: str, investigation_id: str, timeline: List[TimelineEntry]) -> List[Dict[str, Any]]:
    return [{"run_id": run_id, "investigation_id": investigation_id, "position": i, "timestamp": t.timestamp,
             "event_id": t.event_id, "description": t.description} for i, t in enumerate(timeline)]


def iocs_to_rows(run_id: str, investigation_id: str, iocs: List[IOC]) -> List[Dict[str, Any]]:
    return [{"run_id": run_id, "investigation_id": investigation_id, "position": i,
             "ioc_type": o.ioc_type.value, "value": o.value, "context": o.context}
            for i, o in enumerate(iocs)]


def row_to_investigation(r: Mapping[str, Any], related_event_ids: List[str],
                         timeline_rows: List[Mapping[str, Any]], ioc_rows: List[Mapping[str, Any]]) -> Investigation:
    return Investigation(
        detection_id=r["detection_id"], summary=r["summary"], investigation_id=r["investigation_id"],
        related_event_ids=related_event_ids,
        timeline=[TimelineEntry(t["timestamp"], t["event_id"], t["description"]) for t in timeline_rows],
        iocs=[IOC(o["ioc_type"], o["value"], o["context"]) for o in ioc_rows],
        affected_hosts=loads(r["affected_hosts_json"], []), affected_users=loads(r["affected_users_json"], []),
        tactics=loads(r["tactics_json"], []), techniques=loads(r["techniques_json"], []),
        findings=loads(r["findings_json"], []), confidence=r["confidence"], created_at=r["created_at"])


def risk_to_row(run_id: str, ra: RiskAssessment, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "assessment_id": ra.assessment_id, "seq": seq, "detection_id": ra.detection_id,
        "investigation_id": ra.investigation_id, "risk_score": ra.risk_score, "severity": ra.severity.value,
        "rank": ra.rank, "factors_json": dumps(ra.factors), "rationale": ra.rationale,
        "created_at": ra.created_at,
    }


def row_to_risk(r: Mapping[str, Any]) -> RiskAssessment:
    return RiskAssessment(
        detection_id=r["detection_id"], risk_score=r["risk_score"], severity=r["severity"],
        assessment_id=r["assessment_id"], investigation_id=r["investigation_id"],
        factors=loads(r["factors_json"], {}), rank=r["rank"], rationale=r["rationale"],
        created_at=r["created_at"])


def response_to_row(run_id: str, a: ResponseAction, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "action_id": a.action_id, "seq": seq, "assessment_id": a.assessment_id,
        "action_type": a.action_type.value, "target": a.target, "rationale": a.rationale,
        "priority": a.priority, "automated": 1 if a.automated else 0, "status": a.status.value,
        "created_at": a.created_at, "updated_at": a.created_at,
    }


def row_to_response(r: Mapping[str, Any]) -> ResponseAction:
    return ResponseAction(
        assessment_id=r["assessment_id"], action_type=r["action_type"], target=r["target"],
        rationale=r["rationale"], action_id=r["action_id"], priority=r["priority"],
        automated=bool(r["automated"]), status=r["status"], created_at=r["created_at"])


def report_to_row(run_id: str, rep: Report) -> Dict[str, Any]:
    return {
        "run_id": run_id, "report_id": rep.report_id, "title": rep.title, "summary": rep.summary,
        "generated_at": rep.generated_at, "totals_json": dumps(rep.totals),
        "severity_counts_json": dumps(rep.severity_counts), "top_findings_json": dumps(rep.top_findings),
        "output_paths_json": dumps(rep.output_paths),
    }


def row_to_report(r: Mapping[str, Any]) -> Report:
    return Report(
        run_id=r["run_id"], title=r["title"], summary=r["summary"], report_id=r["report_id"],
        generated_at=r["generated_at"], totals=loads(r["totals_json"], {}),
        severity_counts=loads(r["severity_counts_json"], {}), top_findings=loads(r["top_findings_json"], []),
        output_paths=loads(r["output_paths_json"], {}))


def incident_to_row(run_id: str, i: IncidentRecord, seq: Optional[int]) -> Dict[str, Any]:
    return {
        "run_id": run_id, "incident_id": i.incident_id, "seq": seq, "detection_id": i.detection_id,
        "investigation_id": i.investigation_id, "assessment_id": i.assessment_id,
        "attack_type": i.attack_type.value, "confidence": i.confidence, "anomaly_score": i.anomaly_score,
        "risk_score": i.risk_score, "severity": i.severity.value if i.severity else None,
        "event_ids_json": dumps(i.event_ids), "related_event_ids_json": dumps(i.related_event_ids),
        "investigation_summary": i.investigation_summary, "findings_json": dumps(i.findings),
        "iocs_json": dumps(i.iocs), "tactics_json": dumps(i.tactics), "techniques_json": dumps(i.techniques),
        "completeness": i.completeness.value, "triage_status": i.triage_status.value, "notes": i.notes,
        "created_at": i.created_at, "updated_at": i.updated_at,
    }


def incident_event_rows(run_id: str, i: IncidentRecord) -> List[Dict[str, Any]]:
    seeds = set(i.event_ids)
    ordered = list(dict.fromkeys(list(i.related_event_ids) + list(i.event_ids)))
    return [{"run_id": run_id, "incident_id": i.incident_id, "event_id": eid,
             "is_seed": 1 if eid in seeds else 0} for eid in ordered]


def row_to_incident(r: Mapping[str, Any]) -> IncidentRecord:
    return IncidentRecord(
        incident_id=r["incident_id"], detection_id=r["detection_id"], attack_type=r["attack_type"],
        confidence=r["confidence"], investigation_id=r["investigation_id"], assessment_id=r["assessment_id"],
        anomaly_score=r["anomaly_score"], risk_score=r["risk_score"], severity=r["severity"],
        event_ids=loads(r["event_ids_json"], []), related_event_ids=loads(r["related_event_ids_json"], []),
        investigation_summary=r["investigation_summary"], findings=loads(r["findings_json"], []),
        iocs=loads(r["iocs_json"], []), tactics=loads(r["tactics_json"], []),
        techniques=loads(r["techniques_json"], []), completeness=r["completeness"],
        triage_status=r["triage_status"], notes=r["notes"], created_at=r["created_at"],
        updated_at=r["updated_at"])


def agent_run_to_row(run_id: str, seq: int, rec: AgentRunRecord) -> Dict[str, Any]:
    return {"run_id": run_id, "seq": seq, "agent": rec.agent.value, "status": rec.status.value,
            "started_at": rec.started_at, "finished_at": rec.finished_at, "duration_ms": rec.duration_ms,
            "items_in": rec.items_in, "items_out": rec.items_out}


def row_to_agent_run(r: Mapping[str, Any]) -> AgentRunRecord:
    return AgentRunRecord(agent=r["agent"], status=r["status"], started_at=r["started_at"],
                          finished_at=r["finished_at"], duration_ms=r["duration_ms"],
                          items_in=r["items_in"], items_out=r["items_out"])


def agent_error_to_row(run_id: str, seq: int, err: AgentError) -> Dict[str, Any]:
    return {"run_id": run_id, "seq": seq, "agent": err.agent.value, "code": err.code.value,
            "message": err.message, "recoverable": 1 if err.recoverable else 0,
            "details_json": dumps(err.details), "timestamp": err.timestamp}


def row_to_agent_error(r: Mapping[str, Any]) -> AgentError:
    return AgentError(agent=r["agent"], code=r["code"], message=r["message"],
                      recoverable=bool(r["recoverable"]), details=loads(r["details_json"], {}),
                      timestamp=r["timestamp"])
