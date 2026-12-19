"""
core/shared_state.py  --  Sentinel AI shared data schemas, Shared State and agent base contract.

OWNER: Person 1 (Lead Architect).  Other members MUST NOT edit this file.
To request a change, open an Architecture Change Request (see docs/architecture.md, section 10).

Contents
    1. Enums                      (fixed vocabularies used by every agent)
    2. Exceptions                 (SentinelError family, AgentFailure)
    3. Data schemas               (RawInput, LogEvent, Detection, Investigation, ...)
    4. SharedState                (the single object passed through the pipeline)
    5. BaseAgent                  (the contract every agent class inherits)
    6. make_mock_state()          (ready-made state for independent testing)

Dependencies: Python >= 3.10 standard library ONLY (no third-party packages).
"""
from __future__ import annotations

import dataclasses
import json
import time
import traceback
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union, get_args, get_origin, get_type_hints

SCHEMA_VERSION = "1.0.0"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def utc_now_iso() -> str:
    """Current time as an ISO-8601 UTC string (the ONLY timestamp format in Sentinel AI)."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    """Create an identifier such as 'evt-3f9a1c2b7d10'. Prefixes: run, evt, det, inv, ra, act, rep."""
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 string ('Z' accepted). Naive values are treated as UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"timestamp must be a non-empty ISO-8601 string, got {value!r}")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
# 1. Enums  (values are lowercase snake_case strings; never rename them)
# --------------------------------------------------------------------------- #
class AgentName(str, Enum):
    INGESTION = "ingestion"
    DETECTION = "detection"
    INVESTIGATION = "investigation"
    RISK = "risk"
    RESPONSE = "response"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: float, thresholds: Optional[Dict[str, float]] = None) -> "Severity":
        """Map a 0-100 risk score to a Severity. thresholds = lower bound of low/medium/high/critical."""
        t = thresholds or {"low": 20, "medium": 40, "high": 60, "critical": 80}
        if score >= t["critical"]:
            return cls.CRITICAL
        if score >= t["high"]:
            return cls.HIGH
        if score >= t["medium"]:
            return cls.MEDIUM
        if score >= t["low"]:
            return cls.LOW
        return cls.INFO


class AttackType(str, Enum):
    NORMAL = "normal"
    DOS = "dos"
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    MALWARE = "malware"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PHISHING = "phishing"
    ANOMALY = "anomaly"      # flagged as unusual but not classifiable
    UNKNOWN = "unknown"


class SourceType(str, Enum):
    AUTO = "auto"
    CSV = "csv"
    JSON = "json"
    SYSLOG = "syslog"
    AUTH_LOG = "auth_log"


class PipelineStage(str, Enum):
    CREATED = "created"
    INGESTED = "ingested"
    DETECTED = "detected"
    INVESTIGATED = "investigated"
    RISK_SCORED = "risk_scored"
    RESPONDED = "responded"
    FAILED = "failed"


class AgentStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"      # finished, but recorded recoverable errors
    SKIPPED = "skipped"      # nothing to do (empty upstream result)
    FAILED = "failed"        # fatal: outputs must not be trusted


class ActionType(str, Enum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_ACCOUNT = "disable_account"
    RESET_CREDENTIALS = "reset_credentials"
    MONITOR = "monitor"
    ESCALATE = "escalate"
    NO_ACTION = "no_action"


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    EXECUTED = "executed"
    REJECTED = "rejected"


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    USER = "user"
    HOST = "host"


class ErrorCode(str, Enum):
    INVALID_INPUT = "invalid_input"
    MISSING_INPUT = "missing_input"
    PARSE_ERROR = "parse_error"
    VALIDATION_ERROR = "validation_error"
    IO_ERROR = "io_error"
    MODEL_NOT_FOUND = "model_not_found"
    MODEL_LOAD_FAILED = "model_load_failed"
    FEATURE_MISMATCH = "feature_mismatch"
    CONFIG_ERROR = "config_error"
    TIMEOUT = "timeout"
    INTERNAL_ERROR = "internal_error"


# --------------------------------------------------------------------------- #
# 2. Exceptions
# --------------------------------------------------------------------------- #
class SentinelError(Exception):
    """Base class for all Sentinel AI exceptions."""


class ValidationError(SentinelError, ValueError):
    """A schema object received invalid data."""


class OwnershipError(SentinelError):
    """An agent tried to write a SharedState field it does not own."""


class AgentFailure(SentinelError):
    """Raise inside BaseAgent.process() for a FATAL, expected failure.

    BaseAgent.run() converts it into an AgentError + AgentStatus.FAILED. Never let it escape run().
    """

    def __init__(self, code: ErrorCode, message: str, recoverable: bool = False,
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.code = ErrorCode(code)
        self.recoverable = recoverable      # hint: the orchestrator MAY retry
        self.details = details or {}


# --------------------------------------------------------------------------- #
# Serialization helpers (dataclass <-> plain JSON-safe dict)
# --------------------------------------------------------------------------- #
def _to_plain(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _to_plain(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(i) for i in obj]
    if isinstance(obj, dict):
        return {str(k): _to_plain(v) for k, v in obj.items()}
    return obj


def _from_plain(tp: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = get_origin(tp)
    if origin is Union:
        args = [a for a in get_args(tp) if a is not type(None)]
        return _from_plain(args[0], value) if len(args) == 1 else value
    if origin is list:
        (inner,) = get_args(tp)
        return [_from_plain(inner, v) for v in value]
    if origin is dict:
        args = get_args(tp)
        inner = args[1] if len(args) == 2 else Any
        return {k: _from_plain(inner, v) for k, v in value.items()}
    if isinstance(tp, type) and issubclass(tp, Enum):
        return tp(value)
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return tp.from_dict(value)
    return value


class _Serializable:
    """Mixin giving every schema to_dict()/from_dict(). Unknown keys are ignored (forward compatible)."""

    def to_dict(self) -> Dict[str, Any]:
        return _to_plain(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        if not isinstance(data, dict):
            raise ValidationError(f"{cls.__name__}.from_dict expects a dict, got {type(data).__name__}")
        hints = get_type_hints(cls)
        kwargs = {f.name: _from_plain(hints[f.name], data[f.name])
                  for f in dataclasses.fields(cls) if f.name in data}
        return cls(**kwargs)


def _coerce_enum(enum_cls: Any, value: Any, name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(e.value for e in enum_cls)
        raise ValidationError(f"{name}={value!r} is invalid; allowed: {allowed}") from exc


def _check_range(name: str, value: float, low: float, high: float) -> None:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not (low <= value <= high):
        raise ValidationError(f"{name}={value!r} must be a number in [{low}, {high}]")


# --------------------------------------------------------------------------- #
# 3. Data schemas
# --------------------------------------------------------------------------- #
@dataclass
class RawInput(_Serializable):
    """What the user/orchestrator hands to the Ingestion agent. Provide `path` OR `records`."""
    source_type: SourceType = SourceType.AUTO
    path: Optional[str] = None
    records: List[Dict[str, Any]] = field(default_factory=list)   # raw, unparsed dicts
    options: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.source_type = _coerce_enum(SourceType, self.source_type, "source_type")


@dataclass
class LogEvent(_Serializable):
    """One normalized security event. Produced by Ingestion; read by every later agent."""
    timestamp: str                                   # ISO-8601 (required)
    source: str                                      # e.g. "auth.log", "nsl_kdd.csv"
    event_id: str = field(default_factory=lambda: new_id("evt"))
    event_type: str = "unknown"                      # e.g. "login_failed", "connection"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None                   # lowercase: "tcp", "udp", "icmp"
    user: Optional[str] = None
    host: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None                     # "success" | "failure" | other
    bytes_in: int = 0
    bytes_out: int = 0
    duration: float = 0.0                            # seconds
    label: Optional[str] = None                      # ground-truth label if the dataset has one
    features: Dict[str, float] = field(default_factory=dict)   # model inputs; keys = config.detection.feature_columns
    attributes: Dict[str, Any] = field(default_factory=dict)   # any extra parsed fields
    raw: Optional[str] = None                        # original line/record text

    def __post_init__(self) -> None:
        parse_timestamp(self.timestamp)
        for name in ("src_port", "dst_port"):
            value = getattr(self, name)
            if value is not None:
                _check_range(name, value, 0, 65535)
        for name in ("bytes_in", "bytes_out", "duration"):
            _check_range(name, getattr(self, name), 0, float("inf"))
        try:
            self.features = {str(k): float(v) for k, v in self.features.items()}
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"features must map str -> number: {exc}") from exc


@dataclass
class Detection(_Serializable):
    """A suspicious event (or event group) flagged by the Detection agent. Benign events are NOT emitted."""
    event_ids: List[str]                             # >= 1 LogEvent.event_id
    attack_type: AttackType
    confidence: float                                # 0.0 - 1.0
    detection_id: str = field(default_factory=lambda: new_id("det"))
    anomaly_score: float = 0.0
    model_name: str = ""
    model_version: str = ""
    detected_at: str = field(default_factory=utc_now_iso)
    explanation: Dict[str, float] = field(default_factory=dict)   # feature -> contribution

    def __post_init__(self) -> None:
        if not self.event_ids:
            raise ValidationError("Detection.event_ids must contain at least one event id")
        self.attack_type = _coerce_enum(AttackType, self.attack_type, "attack_type")
        _check_range("confidence", self.confidence, 0.0, 1.0)


@dataclass
class TimelineEntry(_Serializable):
    timestamp: str
    event_id: str
    description: str

    def __post_init__(self) -> None:
        parse_timestamp(self.timestamp)


@dataclass
class IOC(_Serializable):
    """Indicator of compromise."""
    ioc_type: IOCType
    value: str
    context: str = ""

    def __post_init__(self) -> None:
        self.ioc_type = _coerce_enum(IOCType, self.ioc_type, "ioc_type")


@dataclass
class Investigation(_Serializable):
    """Context built by the Investigation agent for ONE detection."""
    detection_id: str
    summary: str
    investigation_id: str = field(default_factory=lambda: new_id("inv"))
    related_event_ids: List[str] = field(default_factory=list)
    timeline: List[TimelineEntry] = field(default_factory=list)     # sorted by timestamp ascending
    iocs: List[IOC] = field(default_factory=list)
    affected_hosts: List[str] = field(default_factory=list)
    affected_users: List[str] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)                # MITRE ATT&CK tactic names
    techniques: List[str] = field(default_factory=list)             # MITRE ATT&CK ids, e.g. "T1110"
    findings: List[str] = field(default_factory=list)
    confidence: float = 0.0
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if not self.detection_id:
            raise ValidationError("Investigation.detection_id is required")
        _check_range("confidence", self.confidence, 0.0, 1.0)


@dataclass
class RiskAssessment(_Serializable):
    """Risk score for ONE detection. Produced by the Risk agent."""
    detection_id: str
    risk_score: float                                # 0 - 100
    severity: Severity
    assessment_id: str = field(default_factory=lambda: new_id("ra"))
    investigation_id: Optional[str] = None
    factors: Dict[str, float] = field(default_factory=dict)   # factor name -> value in [0, 1]
    rank: int = 0                                    # 1 = highest risk in this run; 0 = not ranked
    rationale: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.severity = _coerce_enum(Severity, self.severity, "severity")
        _check_range("risk_score", self.risk_score, 0, 100)
        if self.rank < 0:
            raise ValidationError("rank must be >= 0")


@dataclass
class ResponseAction(_Serializable):
    """A RECOMMENDED action. Sentinel AI never executes actions itself (automated stays False)."""
    assessment_id: str
    action_type: ActionType
    target: str                                      # ip, host, username ... ("" for NO_ACTION)
    rationale: str
    action_id: str = field(default_factory=lambda: new_id("act"))
    priority: int = 3                                # 1 (urgent) - 5 (low)
    automated: bool = False
    status: ActionStatus = ActionStatus.PROPOSED
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.action_type = _coerce_enum(ActionType, self.action_type, "action_type")
        self.status = _coerce_enum(ActionStatus, self.status, "status")
        if not (1 <= self.priority <= 5):
            raise ValidationError("priority must be in 1..5")


@dataclass
class Report(_Serializable):
    """Final summary produced by the Response agent (exactly one per run)."""
    run_id: str
    title: str
    summary: str
    report_id: str = field(default_factory=lambda: new_id("rep"))
    generated_at: str = field(default_factory=utc_now_iso)
    totals: Dict[str, int] = field(default_factory=dict)           # events, detections, ...
    severity_counts: Dict[str, int] = field(default_factory=dict)  # severity value -> count
    top_findings: List[str] = field(default_factory=list)
    output_paths: Dict[str, str] = field(default_factory=dict)     # "json"/"markdown"/"html" -> file path


@dataclass
class AgentError(_Serializable):
    agent: AgentName
    code: ErrorCode
    message: str
    recoverable: bool = True
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.agent = _coerce_enum(AgentName, self.agent, "agent")
        self.code = _coerce_enum(ErrorCode, self.code, "code")


@dataclass
class AgentRunRecord(_Serializable):
    agent: AgentName
    status: AgentStatus
    started_at: str
    finished_at: str
    duration_ms: float = 0.0
    items_in: int = 0
    items_out: int = 0

    def __post_init__(self) -> None:
        self.agent = _coerce_enum(AgentName, self.agent, "agent")
        self.status = _coerce_enum(AgentStatus, self.status, "status")


# --------------------------------------------------------------------------- #
# 4. Shared State
# --------------------------------------------------------------------------- #
PIPELINE_ORDER: List[AgentName] = [
    AgentName.INGESTION, AgentName.DETECTION, AgentName.INVESTIGATION,
    AgentName.RISK, AgentName.RESPONSE,
]

# Field-level WRITE ownership. An agent may write ONLY the fields listed for it.
OUTPUT_FIELDS: Dict[AgentName, tuple] = {
    AgentName.INGESTION: ("events",),
    AgentName.DETECTION: ("detections",),
    AgentName.INVESTIGATION: ("investigations",),
    AgentName.RISK: ("risk_assessments",),
    AgentName.RESPONSE: ("responses", "report"),
}

# The pipeline is strictly linear: each agent requires the previous one to have completed.
REQUIRED_UPSTREAM: Dict[AgentName, AgentName] = {
    AgentName.DETECTION: AgentName.INGESTION,
    AgentName.INVESTIGATION: AgentName.DETECTION,
    AgentName.RISK: AgentName.INVESTIGATION,
    AgentName.RESPONSE: AgentName.RISK,
}

# The field whose length is reported as `items_in` for each agent.
_INPUT_FIELD: Dict[AgentName, str] = {
    AgentName.DETECTION: "events",
    AgentName.INVESTIGATION: "detections",
    AgentName.RISK: "detections",
    AgentName.RESPONSE: "risk_assessments",
}

STAGE_AFTER: Dict[AgentName, PipelineStage] = {
    AgentName.INGESTION: PipelineStage.INGESTED,
    AgentName.DETECTION: PipelineStage.DETECTED,
    AgentName.INVESTIGATION: PipelineStage.INVESTIGATED,
    AgentName.RISK: PipelineStage.RISK_SCORED,
    AgentName.RESPONSE: PipelineStage.RESPONDED,
}

_COMPLETED = (AgentStatus.SUCCESS, AgentStatus.PARTIAL, AgentStatus.SKIPPED)


@dataclass
class SharedState(_Serializable):
    """The single object passed through the pipeline: Orchestrator -> agent 1 -> ... -> agent 5."""
    run_id: str = field(default_factory=lambda: new_id("run"))
    schema_version: str = SCHEMA_VERSION
    created_at: str = field(default_factory=utc_now_iso)
    stage: PipelineStage = PipelineStage.CREATED
    raw_input: RawInput = field(default_factory=RawInput)
    events: List[LogEvent] = field(default_factory=list)                    # written by Ingestion
    detections: List[Detection] = field(default_factory=list)               # written by Detection
    investigations: List[Investigation] = field(default_factory=list)       # written by Investigation
    risk_assessments: List[RiskAssessment] = field(default_factory=list)    # written by Risk
    responses: List[ResponseAction] = field(default_factory=list)           # written by Response
    report: Optional[Report] = None                                         # written by Response
    errors: List[AgentError] = field(default_factory=list)
    run_log: List[AgentRunRecord] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)                  # free-form, JSON-safe, any agent may ADD keys prefixed "<agent>."

    def __post_init__(self) -> None:
        self.stage = _coerce_enum(PipelineStage, self.stage, "stage")

    # ---- (de)serialization ------------------------------------------------ #
    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> "SharedState":
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid SharedState JSON: {exc}") from exc

    # ---- controlled writes ------------------------------------------------ #
    def write_output(self, agent: Union[AgentName, str], field_name: str, value: Any) -> None:
        """Write an agent output field. Raises OwnershipError if `agent` does not own `field_name`."""
        agent = AgentName(agent)
        if field_name not in OUTPUT_FIELDS[agent]:
            raise OwnershipError(
                f"agent '{agent.value}' may only write {OUTPUT_FIELDS[agent]}, not '{field_name}'")
        if field_name == "report":
            if value is not None and not isinstance(value, Report):
                raise ValidationError("report must be a Report or None")
        elif not isinstance(value, list):
            raise ValidationError(f"{field_name} must be a list")
        setattr(self, field_name, value)

    def add_error(self, agent: Union[AgentName, str], code: ErrorCode, message: str,
                  recoverable: bool = True, details: Optional[Dict[str, Any]] = None) -> AgentError:
        err = AgentError(agent=agent, code=code, message=message,
                         recoverable=recoverable, details=details or {})
        self.errors.append(err)
        return err

    def record_run(self, agent: AgentName, status: AgentStatus, started_at: str, finished_at: str,
                   duration_ms: float, items_in: int, items_out: int) -> AgentRunRecord:
        rec = AgentRunRecord(agent=agent, status=status, started_at=started_at,
                             finished_at=finished_at, duration_ms=duration_ms,
                             items_in=items_in, items_out=items_out)
        self.run_log.append(rec)
        return rec

    # ---- queries ---------------------------------------------------------- #
    def has_completed(self, agent: AgentName) -> bool:
        return any(r.agent == agent and r.status in _COMPLETED for r in self.run_log)

    def missing_inputs(self, agent: Union[AgentName, str]) -> List[str]:
        """Names of required inputs that are absent. Empty list = the agent may run."""
        agent = AgentName(agent)
        if agent == AgentName.INGESTION:
            ri = self.raw_input
            return [] if (ri.path or ri.records) else ["raw_input.path or raw_input.records"]
        upstream = REQUIRED_UPSTREAM[agent]
        return [] if self.has_completed(upstream) else [f"{upstream.value} agent has not completed"]

    def input_count(self, agent: AgentName) -> int:
        if agent == AgentName.INGESTION:
            return len(self.raw_input.records) or (1 if self.raw_input.path else 0)
        return len(getattr(self, _INPUT_FIELD[agent]))

    def output_count(self, agent: AgentName) -> int:
        total = 0
        for name in OUTPUT_FIELDS[agent]:
            value = getattr(self, name)
            total += (0 if value is None else 1) if name == "report" else len(value)
        return total

    def summary(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id, "stage": self.stage.value, "events": len(self.events),
            "detections": len(self.detections), "investigations": len(self.investigations),
            "risk_assessments": len(self.risk_assessments), "responses": len(self.responses),
            "errors": len(self.errors), "has_report": self.report is not None,
        }


# --------------------------------------------------------------------------- #
# 5. Agent base contract
# --------------------------------------------------------------------------- #
def _load_default_config() -> Any:
    """Lazy import so this module stays importable on its own (config.py lives at the project root)."""
    try:
        from config import get_config
        return get_config()
    except ImportError:          # pragma: no cover - standalone use
        return None


class BaseAgent(ABC):
    """Every agent inherits this class and implements ONLY `process()`.

    Rules
        * Set the class attribute `name` to the agent's AgentName.
        * Do NOT override `run()`  (enforced: a TypeError is raised at class-definition time).
        * In `process(state)` read your input fields, then write ONLY your own output fields via
          `state.write_output(self.name, "<field>", value)`.
        * Fatal, expected problem  -> raise AgentFailure(code, message).
        * Per-record, recoverable  -> state.add_error(self.name, code, message, recoverable=True)
          and continue (the run ends as PARTIAL).
        * Never print/exit/raise anything else on purpose; unexpected exceptions are caught by run().
        * Empty input is NOT an error: write an empty list and return.
    """

    name: AgentName

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if "run" in cls.__dict__:
            raise TypeError(f"{cls.__name__} must not override run(); implement process() instead")

    def __init__(self, config: Any = None) -> None:
        self.config = config if config is not None else _load_default_config()

    @abstractmethod
    def process(self, state: SharedState) -> None:
        """Agent logic. Mutates `state` (own output fields only). Return value is ignored."""

    def run(self, state: SharedState) -> SharedState:
        """Standard entry point used by the Orchestrator. Never raises; returns the same state object."""
        started = utc_now_iso()
        t0 = time.perf_counter()
        errors_before = len(state.errors)
        status = AgentStatus.SUCCESS
        items_in = items_out = 0
        try:
            missing = state.missing_inputs(self.name)
            if missing:
                raise AgentFailure(ErrorCode.MISSING_INPUT, "Missing required input: " + ", ".join(missing))
            items_in = state.input_count(self.name)
            self.process(state)
            items_out = state.output_count(self.name)
            if any(e.agent == self.name for e in state.errors[errors_before:]):
                status = AgentStatus.PARTIAL
            elif items_in == 0 and items_out == 0 and self.name != AgentName.INGESTION:
                status = AgentStatus.SKIPPED
        except AgentFailure as exc:
            state.add_error(self.name, exc.code, str(exc), exc.recoverable, exc.details)
            status = AgentStatus.FAILED
        except ValidationError as exc:
            state.add_error(self.name, ErrorCode.VALIDATION_ERROR, str(exc), False)
            status = AgentStatus.FAILED
        except Exception as exc:  # noqa: BLE001 - run() is the last line of defence by design
            state.add_error(self.name, ErrorCode.INTERNAL_ERROR, f"{type(exc).__name__}: {exc}", False,
                            {"traceback": traceback.format_exc()})
            status = AgentStatus.FAILED
        duration_ms = round((time.perf_counter() - t0) * 1000, 3)
        state.record_run(self.name, status, started, utc_now_iso(), duration_ms, items_in, items_out)
        state.stage = PipelineStage.FAILED if status == AgentStatus.FAILED else STAGE_AFTER[self.name]
        return state


# --------------------------------------------------------------------------- #
# 6. Mock state factory  (use it to test your agent WITHOUT the other agents)
# --------------------------------------------------------------------------- #
_FEATURE_KEYS = ("duration", "bytes_in", "bytes_out", "src_port", "dst_port",
                 "failed_logins_1m", "conn_count_1m", "unique_dst_ports_1m", "error_rate_1m")
_ATTACKER_IP = "203.0.113.50"
_TARGET_IP = "10.0.0.5"


def _mock_raw_records() -> List[Dict[str, Any]]:
    recs = [{"timestamp": f"2026-11-19T10:00:0{i}+00:00", "host": "srv-01",
             "message": f"Failed password for admin from {_ATTACKER_IP} port 5112{i} ssh2"} for i in range(1, 5)]
    recs.append({"timestamp": "2026-11-19T10:00:09+00:00", "host": "srv-01",
                 "message": f"Accepted password for admin from {_ATTACKER_IP} port 51130 ssh2"})
    return recs


def _mock_events() -> List[LogEvent]:
    events = []
    for i in range(1, 6):
        ok = i == 5
        feats = {"duration": 0.2, "bytes_in": 120.0, "bytes_out": 80.0, "src_port": 51120.0 + i,
                 "dst_port": 22.0, "failed_logins_1m": float(min(i, 4)), "conn_count_1m": float(i),
                 "unique_dst_ports_1m": 1.0, "error_rate_1m": 0.0 if ok else 1.0}
        events.append(LogEvent(
            event_id=f"evt-000{i}", timestamp=f"2026-11-19T10:00:0{i if i < 5 else 9}+00:00",
            source="auth.log", event_type="login_success" if ok else "login_failed",
            src_ip=_ATTACKER_IP, dst_ip=_TARGET_IP, src_port=51120 + i, dst_port=22, protocol="tcp",
            user="admin", host="srv-01", action="login", status="success" if ok else "failure",
            bytes_in=120, bytes_out=80, duration=0.2, features=feats,
            raw=_mock_raw_records()[i - 1]["message"]))
    return events


def _mock_detections() -> List[Detection]:
    expl = {"failed_logins_1m": 0.62, "conn_count_1m": 0.21}
    return [
        Detection(detection_id="det-0001", event_ids=["evt-0001", "evt-0002", "evt-0003", "evt-0004"],
                  attack_type=AttackType.BRUTE_FORCE, confidence=0.97, anomaly_score=0.91,
                  model_name="mock_random_forest", model_version="0.0.0-mock", explanation=expl),
        Detection(detection_id="det-0002", event_ids=["evt-0005"], attack_type=AttackType.BRUTE_FORCE,
                  confidence=0.88, anomaly_score=0.74, model_name="mock_random_forest",
                  model_version="0.0.0-mock", explanation=expl),
    ]


def _mock_investigations() -> List[Investigation]:
    ioc = [IOC(IOCType.IP, _ATTACKER_IP, "source of repeated failed SSH logins")]
    return [
        Investigation(
            investigation_id="inv-0001", detection_id="det-0001",
            summary="4 failed SSH logins for 'admin' from 203.0.113.50 within 4 seconds.",
            related_event_ids=["evt-0001", "evt-0002", "evt-0003", "evt-0004"],
            timeline=[TimelineEntry(f"2026-11-19T10:00:0{i}+00:00", f"evt-000{i}", "Failed SSH login")
                      for i in range(1, 5)],
            iocs=ioc, affected_hosts=["srv-01"], affected_users=["admin"],
            tactics=["Credential Access"], techniques=["T1110"],
            findings=["Rapid repeated authentication failures from one external IP"], confidence=0.9),
        Investigation(
            investigation_id="inv-0002", detection_id="det-0002",
            summary="Successful SSH login for 'admin' right after repeated failures from the same IP.",
            related_event_ids=["evt-0001", "evt-0002", "evt-0003", "evt-0004", "evt-0005"],
            timeline=[TimelineEntry("2026-11-19T10:00:09+00:00", "evt-0005", "Successful SSH login")],
            iocs=ioc, affected_hosts=["srv-01"], affected_users=["admin"],
            tactics=["Credential Access", "Initial Access"], techniques=["T1110", "T1078"],
            findings=["Possible account compromise: success follows brute-force pattern"], confidence=0.85),
    ]


def _mock_risk() -> List[RiskAssessment]:
    return [
        RiskAssessment(assessment_id="ra-0001", detection_id="det-0001", investigation_id="inv-0001",
                       risk_score=78.5, severity=Severity.HIGH, rank=2,
                       factors={"detection_confidence": 0.97, "asset_criticality": 0.6, "event_volume": 0.4,
                                "ioc_reputation": 0.5, "recurrence": 0.3},
                       rationale="High-confidence brute force against a server."),
        RiskAssessment(assessment_id="ra-0002", detection_id="det-0002", investigation_id="inv-0002",
                       risk_score=86.0, severity=Severity.CRITICAL, rank=1,
                       factors={"detection_confidence": 0.88, "asset_criticality": 0.9, "event_volume": 0.5,
                                "ioc_reputation": 0.7, "recurrence": 0.6},
                       rationale="Likely successful compromise of an admin account."),
    ]


def _mock_responses() -> List[ResponseAction]:
    return [
        ResponseAction(action_id="act-0001", assessment_id="ra-0002", action_type=ActionType.BLOCK_IP,
                       target=_ATTACKER_IP, priority=1, rationale="Source of confirmed brute-force activity."),
        ResponseAction(action_id="act-0002", assessment_id="ra-0002", action_type=ActionType.RESET_CREDENTIALS,
                       target="admin", priority=1, rationale="Account may be compromised."),
        ResponseAction(action_id="act-0003", assessment_id="ra-0001", action_type=ActionType.MONITOR,
                       target="srv-01", priority=3, rationale="Watch for further attempts."),
    ]


def make_mock_state(up_to: Optional[AgentName] = None, run_id: str = "run-mock00000001") -> SharedState:
    """Return a realistic, deterministic SharedState.

    `up_to=AgentName.X`  -> the state exactly as X would receive it (all agents BEFORE X completed).
    `up_to=None`         -> the state after all five agents completed (includes the report).
    Scenario: SSH brute force from 203.0.113.50 against srv-01 followed by a successful login.
    """
    state = SharedState(run_id=run_id, created_at="2026-11-19T10:00:00+00:00",
                        raw_input=RawInput(source_type=SourceType.AUTH_LOG, records=_mock_raw_records()))
    stop = AgentName(up_to) if up_to is not None else None
    for agent in PIPELINE_ORDER:
        if agent == stop:
            break
        items_in = state.input_count(agent) if agent != AgentName.INGESTION else len(state.raw_input.records)
        if agent == AgentName.INGESTION:
            state.write_output(agent, "events", _mock_events())
        elif agent == AgentName.DETECTION:
            state.write_output(agent, "detections", _mock_detections())
        elif agent == AgentName.INVESTIGATION:
            state.write_output(agent, "investigations", _mock_investigations())
        elif agent == AgentName.RISK:
            state.write_output(agent, "risk_assessments", _mock_risk())
        else:
            state.write_output(agent, "responses", _mock_responses())
            state.write_output(agent, "report", Report(
                run_id=state.run_id, report_id="rep-0001", title="Sentinel AI Incident Report",
                summary="2 detections (1 critical, 1 high) from 5 events.",
                generated_at="2026-11-19T10:00:30+00:00",
                totals={"events": 5, "detections": 2, "investigations": 2, "responses": 3},
                severity_counts={"critical": 1, "high": 1},
                top_findings=["Possible account compromise: success follows brute-force pattern"],
                output_paths={}))
        state.record_run(agent, AgentStatus.SUCCESS, "2026-11-19T10:00:00+00:00",
                         "2026-11-19T10:00:01+00:00", 1000.0, items_in, state.output_count(agent))
        state.stage = STAGE_AFTER[agent]
    return state


if __name__ == "__main__":
    demo = make_mock_state()
    print(json.dumps(demo.summary(), indent=2))
    assert SharedState.from_json(demo.to_json()).to_dict() == demo.to_dict()
    print("shared_state.py self-check OK")
