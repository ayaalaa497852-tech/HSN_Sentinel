# Sentinel AI — Integration Contracts

**Owner:** Person 1 (Lead Architect) · Schema version 1.0.0

This document is the contract between team members. If your agent follows your section and the common rules, it integrates with the others without further coordination. Anything unclear → open an ACR (`architecture.md` section 10).

All imports come from `core.shared_state` and `config`.

---

## 1. Common rules for every agent

### 1.1 Skeleton

```python
from core.shared_state import BaseAgent, AgentName, AgentFailure, ErrorCode, SharedState

class DetectionAgent(BaseAgent):
    name = AgentName.DETECTION                  # REQUIRED class attribute

    def __init__(self, config=None) -> None:    # optional; always call super
        super().__init__(config)                # self.config = config or get_config()

    def process(self, state: SharedState) -> None:
        ...                                     # read upstream, write own fields, return None
```

### 1.2 Rules

| # | Rule |
|---|---|
| R1 | Implement `process()` only. **Never override `run()`** (a `TypeError` is raised at class definition). |
| R2 | Write only your own output fields, using `state.write_output(self.name, "<field>", value)`. Values must be `list` (or `Report`/`None` for `report`). |
| R3 | Do not modify upstream data (`events`, `detections`, ...). Treat it as read-only. |
| R4 | Fatal, expected problem → `raise AgentFailure(ErrorCode.X, "message", recoverable=False)`. |
| R5 | Per-record, recoverable problem → `state.add_error(self.name, ErrorCode.X, "message", recoverable=True)` and continue. The run ends `PARTIAL`. |
| R6 | Empty input is **not** an error: `write_output(..., [])` and return. The run ends `SKIPPED`. |
| R7 | No `print`, `sys.exit`, global state, network calls or file writes outside `cfg.paths.*`. |
| R8 | Read every tunable value from `self.config`. Never hard-code thresholds or paths. |
| R9 | Output is deterministic for the same input (stable ordering, no random IDs in tests unless seeded; pass explicit IDs in tests). |
| R10 | Extra info goes in `state.metadata["<agent>.<key>"]`, JSON-safe values only. |
| R11 | Schemas validate themselves; construct them with correct types so `ValidationError` never fires. |

### 1.3 What `run()` does for you

```
run(state) -> SharedState        # same object, never raises
  1. missing = state.missing_inputs(self.name)    -> AgentFailure(MISSING_INPUT) if any
  2. items_in = state.input_count(self.name)
  3. self.process(state)
  4. items_out = state.output_count(self.name)
  5. status: PARTIAL if this agent added errors; SKIPPED if items_in == 0 and items_out == 0
             (not for ingestion); else SUCCESS
  6. AgentFailure / ValidationError / Exception -> AgentError + FAILED
  7. record_run(...) ; state.stage = STAGE_AFTER[name] (or FAILED)
```

### 1.4 Status and error reference

| `AgentStatus` | Meaning | Downstream effect |
|---|---|---|
| `success` | Finished cleanly | next agent runs |
| `partial` | Finished with recoverable errors | next agent runs |
| `skipped` | Nothing to do | next agent runs (receives empty list) |
| `failed` | Fatal; outputs must not be trusted | pipeline stops (default) |

| `ErrorCode` | Typical use |
|---|---|
| `invalid_input` | Option or value out of the accepted set |
| `missing_input` | Raised by `run()` when upstream has not completed or ingestion has no path/records |
| `parse_error` | A record or file cannot be parsed |
| `validation_error` | Schema rejected data |
| `io_error` | File missing or unreadable, cannot write a report |
| `model_not_found` | Model file absent at `cfg.model_path()` |
| `model_load_failed` | Model file exists but cannot be loaded |
| `feature_mismatch` | Model expects different feature columns than config |
| `config_error` | Setting invalid for this agent (e.g. `auto_execute = True`) |
| `timeout` | Recorded by the Orchestrator |
| `internal_error` | Unexpected exception (recorded by `run()`) |

---

## 2. Schema reference

`*` = required constructor argument. IDs are generated with `new_id()` when omitted.

### RawInput (set by caller)
| Field | Type | Notes |
|---|---|---|
| `source_type` | `SourceType` | `auto` `csv` `json` `syslog` `auth_log` |
| `path` | `Optional[str]` | file to read |
| `records` | `List[Dict]` | raw unparsed dicts; provide `path` **or** `records` |
| `options` | `Dict` | free-form parser options |

### LogEvent (Ingestion → all)
| Field | Type | Rules |
|---|---|---|
| `timestamp`* | str | ISO-8601, validated |
| `source`* | str | e.g. `auth.log`, `nsl_kdd.csv` |
| `event_id` | str | `evt-...`, unique within a run |
| `event_type` | str | `login_failed`, `connection`, ... default `unknown` |
| `src_ip` `dst_ip` | Optional[str] | |
| `src_port` `dst_port` | Optional[int] | 0–65535 |
| `protocol` | Optional[str] | lowercase |
| `user` `host` `action` `status` | Optional[str] | `status`: `success`/`failure`/other |
| `bytes_in` `bytes_out` | int >= 0 | |
| `duration` | float >= 0 | seconds |
| `label` | Optional[str] | ground truth if the dataset has one |
| `features` | Dict[str, float] | **keys = `cfg.detection.feature_columns`**, all present, `0.0` if unknown |
| `attributes` | Dict | extra parsed fields |
| `raw` | Optional[str] | original line |

### Detection (Detection → Investigation, Risk, Response)
| Field | Type | Rules |
|---|---|---|
| `event_ids`* | List[str] | >= 1, each exists in `state.events` |
| `attack_type`* | `AttackType` | never `normal` (benign events are not emitted) |
| `confidence`* | float | 0–1, >= `cfg.detection.confidence_threshold` |
| `detection_id` | str | `det-...` |
| `anomaly_score` | float | model specific |
| `model_name` `model_version` | str | version from `cfg.detection.model_version` |
| `explanation` | Dict[str, float] | feature → contribution |

### Investigation (Investigation → Risk, Response)
| Field | Type | Rules |
|---|---|---|
| `detection_id`* | str | exists in `state.detections` |
| `summary`* | str | one or two sentences |
| `investigation_id` | str | `inv-...` |
| `related_event_ids` | List[str] | superset of the detection's `event_ids`, all exist, <= `max_related_events` |
| `timeline` | List[TimelineEntry] | ascending by timestamp |
| `iocs` | List[IOC] | `ioc_type` in `IOCType`, `value`, `context` |
| `affected_hosts` `affected_users` | List[str] | |
| `tactics` | List[str] | MITRE ATT&CK tactic names |
| `techniques` | List[str] | MITRE ids, e.g. `T1110` |
| `findings` | List[str] | |
| `confidence` | float | 0–1 |

### RiskAssessment (Risk → Response)
| Field | Type | Rules |
|---|---|---|
| `detection_id`* | str | exists |
| `risk_score`* | float | 0–100 |
| `severity`* | `Severity` | `Severity.from_score(score, cfg.risk.severity_thresholds)` |
| `assessment_id` | str | `ra-...` |
| `investigation_id` | Optional[str] | matching investigation |
| `factors` | Dict[str, float] | keys **exactly** `RISK_FACTORS`, each in [0, 1] |
| `rank` | int | 1 = highest risk in the run; ranks are 1..N without gaps |
| `rationale` | str | |

### ResponseAction (Response → output)
| Field | Type | Rules |
|---|---|---|
| `assessment_id`* | str | exists |
| `action_type`* | `ActionType` | |
| `target`* | str | ip / host / user; `""` for `no_action` |
| `rationale`* | str | |
| `priority` | int | 1 (urgent) – 5 (low) |
| `automated` | bool | always `False` |
| `status` | `ActionStatus` | always `proposed` |

### Report (Response → output)
| Field | Type | Rules |
|---|---|---|
| `run_id`* | str | equals `state.run_id` |
| `title`* `summary`* | str | |
| `totals` | Dict[str, int] | `events detections investigations responses` |
| `severity_counts` | Dict[str, int] | severity value → count |
| `top_findings` | List[str] | |
| `output_paths` | Dict[str, str] | `json`/`markdown`/`html` → file path |

---

## 3. Ingestion agent

| | |
|---|---|
| File / class | `agents/ingestion_agent.py` · `IngestionAgent(BaseAgent)` |
| `name` | `AgentName.INGESTION` |
| Signature | `process(self, state: SharedState) -> None` |
| Reads | `state.raw_input` (`path` or `records`, `source_type`, `options`) |
| Writes | `state.events: List[LogEvent]` |
| Config | `ingestion.max_records`, `ingestion.drop_malformed`, `ingestion.default_timezone`, `detection.feature_columns`, `paths.*` |

**Input format.** `raw_input.records` as raw dicts (e.g. `{"timestamp": "...", "host": "srv-01", "message": "Failed password for admin from 203.0.113.50 port 51121 ssh2"}`) or a file at `raw_input.path` in the format given by `source_type`. For `auto`, detect from the extension and content.

**Output format.** A list of valid `LogEvent`s ordered by timestamp ascending (stable), with unique `event_id`s. Every event's `features` contains **every** key of `cfg.detection.feature_columns` as a float (`0.0` when unknown). Timestamps are ISO-8601 UTC; naive input uses `default_timezone`. Protocols lowercased.

**Behaviour**
- Parse each record independently.
- More than `max_records`: keep the first `max_records` and add one recoverable `invalid_input` error stating how many were dropped.
- Compute the windowed features (`failed_logins_1m`, `conn_count_1m`, `unique_dst_ports_1m`, `error_rate_1m`) over a 1-minute window per source.

**Errors**

| Situation | Handling |
|---|---|
| No path and no records | `run()` raises `missing_input` (automatic) |
| File not found / unreadable | `AgentFailure(io_error)` |
| Unknown/undetectable format | `AgentFailure(invalid_input)` |
| Malformed record, `drop_malformed=True` | skip + `add_error(parse_error, recoverable=True)` naming the record index |
| Malformed record, `drop_malformed=False` | `AgentFailure(parse_error)` |
| Zero valid events | write `[]`, no failure |

**Done when:** every event has a full `features` dict, ids are unique, output sorted, tests cover bad lines and `max_records`.

---

## 4. Detection agent

| | |
|---|---|
| File / class | `agents/detection_agent.py` · `DetectionAgent(BaseAgent)` |
| `name` | `AgentName.DETECTION` |
| Reads | `state.events` |
| Writes | `state.detections: List[Detection]` |
| Config | `detection.model_file`, `detection.model_version`, `detection.confidence_threshold`, `detection.feature_columns`, `cfg.model_path()` |

**Input.** `List[LogEvent]` with full `features`.

**Output.** One `Detection` per suspicious event or event group. Benign events are **not** emitted. Rules:
- Emit only if `confidence >= cfg.detection.confidence_threshold`.
- `attack_type` is a member of `AttackType` and is never `normal`. Use `anomaly` when flagged but not classifiable.
- `event_ids` reference existing events; `model_name` and `model_version` are filled; `explanation` maps feature → contribution.
- Feature matrix is built with **exactly** `cfg.detection.feature_columns`, in that order.
- Output order: by first event timestamp ascending, then `detection_id`.

**Errors**

| Situation | Handling |
|---|---|
| Model file absent at `cfg.model_path()` | `AgentFailure(model_not_found)` |
| Model cannot be loaded | `AgentFailure(model_load_failed)` |
| Model expects different columns/count | `AgentFailure(feature_mismatch)` |
| One event cannot be scored | `add_error(validation_error, recoverable=True)`, skip it |
| `state.events` empty | write `[]` (status `skipped`) |

**Done when:** works with the mock events from `make_mock_state(up_to=AgentName.DETECTION)`, threshold respected at the boundary (`>=`), missing-model path tested.

---

## 5. Investigation agent

| | |
|---|---|
| File / class | `agents/investigation_agent.py` · `InvestigationAgent(BaseAgent)` |
| `name` | `AgentName.INVESTIGATION` |
| Reads | `state.events`, `state.detections` |
| Writes | `state.investigations: List[Investigation]` |
| Config | `investigation.correlation_window_seconds`, `investigation.max_related_events`, `investigation.watchlist_ips` |

**Input.** Events and detections.

**Output.** **Exactly one `Investigation` per `Detection`** (`detection_id` matches). Rules:
- `related_event_ids`: the detection's own events plus events within ± `correlation_window_seconds` of them that share `src_ip`, `dst_ip`, `user` or `host`. Cap at `max_related_events`, always keeping the detection's own events.
- `timeline` ascending by timestamp, entries refer to existing `event_id`s.
- `iocs`: IPs, users, hosts and so on, deduplicated; IPs in `watchlist_ips` get that noted in `context`.
- `tactics` and `techniques` use MITRE ATT&CK names and ids (`T1110`).
- `confidence` in [0, 1]; `summary` is one or two sentences.
- Output order follows `state.detections` order.

**Errors**

| Situation | Handling |
|---|---|
| Detection references an unknown event id | `add_error(validation_error, recoverable=True)`, investigate with the events that exist |
| A single detection cannot be investigated | recoverable error, still emit a minimal `Investigation` (`summary` explaining the gap) so counts stay 1:1 |
| `state.detections` empty | write `[]` |

**Done when:** 1:1 mapping holds, timeline sorted, related ids exist, tested on the mock brute-force scenario.

---

## 6. Risk agent

| | |
|---|---|
| File / class | `agents/risk_agent.py` · `RiskAgent(BaseAgent)` |
| `name` | `AgentName.RISK` |
| Reads | `state.events`, `state.detections`, `state.investigations` |
| Writes | `state.risk_assessments: List[RiskAssessment]` |
| Config | `risk.weights`, `risk.severity_thresholds`, `risk.critical_assets` |

**Input.** Detections with their investigations (matched by `detection_id`).

**Output.** **Exactly one `RiskAssessment` per `Detection`.** Rules:
- `factors` has exactly the keys of `RISK_FACTORS`, each in [0, 1]: `detection_confidence`, `asset_criticality`, `event_volume`, `ioc_reputation`, `recurrence`.
- `risk_score = 100 * sum(weights[f] * factors[f])`, clamped to [0, 100], rounded to 1 decimal.
- `asset_criticality = 1.0` when an affected host or IP is in `risk.critical_assets`.
- `severity = Severity.from_score(risk_score, cfg.risk.severity_thresholds)`. Do not rely on the defaults inside `from_score`.
- `rank`: sort by `risk_score` descending, then `detection_id` ascending; assign 1..N with no gaps.
- `rationale` explains the top contributing factors.
- The exact formulas for each factor are owned by the Risk owner and must be documented in the module docstring.

**Errors**

| Situation | Handling |
|---|---|
| No investigation for a detection | `add_error(validation_error, recoverable=True)`, score with `investigation_id=None` and neutral factors |
| Weights/thresholds invalid | cannot happen after `validate()`; if it does, `AgentFailure(config_error)` |
| `state.detections` empty | write `[]` |

**Done when:** scores within 0–100, ranks contiguous, weights read from config (changing a weight changes the result), tested with the mock.

---

## 7. Response agent

| | |
|---|---|
| File / class | `agents/response_agent.py` · `ResponseAgent(BaseAgent)` |
| `name` | `AgentName.RESPONSE` |
| Reads | `state.risk_assessments`, `state.investigations`, `state.detections`, `state.events` |
| Writes | `state.responses: List[ResponseAction]`, `state.report: Report` |
| Config | `response.auto_execute`, `response.report_formats`, `response.max_actions_per_assessment`, `paths.reports_dir` |

**Input.** Risk assessments (ranked) with investigation context.

**Output.**
- `responses`: for each assessment at most `max_actions_per_assessment` actions, `automated=False`, `status=PROPOSED`, `priority` 1–5 (more severe → lower number), `target` is the real ip/host/user (`""` only for `no_action`). Every `assessment_id` exists.
- `report`: **exactly one** `Report` per run with `run_id == state.run_id`, `totals`, `severity_counts`, `top_findings`.
- Report files: for each format in `response.report_formats` write `reports_dir/<run_id>/report.<json|md|html>` and fill `output_paths`.
- With zero assessments: write `responses = []` and still produce a Report with zero totals (status will be `success` because a report counts as output).

**Errors**

| Situation | Handling |
|---|---|
| `response.auto_execute` is `True` | `AgentFailure(config_error)`; the system only recommends |
| Report file cannot be written | `AgentFailure(io_error)` if the JSON report fails; otherwise recoverable `io_error` for the other formats |
| Unknown format in config | cannot happen after `validate()` |

**Done when:** no action is ever executed or marked `automated`, report totals match the state, files exist for every configured format.

---

## 8. Orchestrator contract

Owner: Integration owner. Specified here so agents and UI can rely on it.

```python
class Orchestrator:
    def __init__(self, config=None,
                 agents: Optional[Dict[AgentName, BaseAgent]] = None) -> None: ...
        # default agents come from agents/*; `agents` lets tests inject fakes

    def run(self, raw_input: RawInput) -> SharedState: ...
        # creates SharedState(raw_input=raw_input) and calls run_state()

    def run_state(self, state: SharedState) -> SharedState: ...
        # runs PIPELINE_ORDER on an existing state (used to resume or test)
```

Behaviour is defined in `architecture.md` section 5 (retries on recoverable failures up to `pipeline.max_retries`, stop on failure unless `continue_on_error`, timeout recording). The Orchestrator never catches agent exceptions itself (agents never raise) and never edits agent output fields.

---

## 9. Cross-agent invariants (check in integration tests)

| # | Invariant |
|---|---|
| I1 | `event_id`s are unique |
| I2 | Every `LogEvent.features` has all keys of `cfg.detection.feature_columns` |
| I3 | Every `Detection.event_ids` ⊆ `{e.event_id for e in events}` |
| I4 | One `Investigation` per `Detection`; `detection_id`s match |
| I5 | `Investigation.related_event_ids` ⊇ its detection's `event_ids` and ⊆ events |
| I6 | One `RiskAssessment` per `Detection`; `factors` keys == `RISK_FACTORS` |
| I7 | `rank` values are `1..N`, no gaps, ordered by descending `risk_score` |
| I8 | Every `ResponseAction.assessment_id` exists; `automated is False`; `status == proposed` |
| I9 | `report is not None`, `report.run_id == state.run_id` |
| I10 | `SharedState.from_json(state.to_json()).to_dict() == state.to_dict()` |
| I11 | Final `state.stage == responded` on a clean run; `failed` otherwise |

Suggested helper (not yet in `core/`; see decision G3): a `validate_integrity(state)` function that asserts I1–I9 and raises `ValidationError`.

## 10. Integration checklist

Before merging an agent to `main`:

1. Class inherits `BaseAgent`, sets `name`, does not override `run()`.
2. Unit tests start from `make_mock_state(up_to=AgentName.<X>)`.
3. Output fields only; upstream untouched.
4. Every error path in this document is tested (fatal and recoverable).
5. Empty-input test passes (status `skipped`).
6. All values come from `self.config`.
7. The relevant invariants from section 9 pass.
8. `python -m core.shared_state` still prints `self-check OK`.

## 11. Example: minimal test for any agent

```python
from core.shared_state import AgentName, AgentStatus, make_mock_state
from agents.detection_agent import DetectionAgent

def test_detection_on_mock():
    state = make_mock_state(up_to=AgentName.DETECTION)
    DetectionAgent().run(state)
    last = state.run_log[-1]
    assert last.status in (AgentStatus.SUCCESS, AgentStatus.PARTIAL)
    assert all(d.event_ids for d in state.detections)
    assert all(d.confidence >= 0.5 for d in state.detections)

def test_detection_empty_events():
    state = make_mock_state(up_to=AgentName.DETECTION)
    state.events = []
    DetectionAgent().run(state)
    assert state.detections == []
    assert state.run_log[-1].status == AgentStatus.SKIPPED
```
