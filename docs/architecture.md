# Sentinel AI — Architecture

**Owner:** Person 1 (Lead Architect) · **Schema version:** 1.0.0 · **Python:** >= 3.10, standard library only for `core/` and `config.py`

Related documents: [`project_structure.md`](project_structure.md) (folders, file ownership) · [`integration_contracts.md`](integration_contracts.md) (per-agent signatures, I/O, errors).

---

## 1. Purpose and scope

Sentinel AI ingests security logs, detects suspicious activity with an ML model, investigates each detection, scores its risk, and **recommends** response actions plus a report. It never executes actions itself (`response.auto_execute = False`).

This document defines the architecture only. The agents, orchestrator, UI and ML training code belong to other team members and are specified through contracts, not implemented here.

## 2. Design principles

1. **One shared object.** A single `SharedState` travels through the pipeline. Agents never call each other.
2. **Strictly linear pipeline.** Ingestion → Detection → Investigation → Risk → Response. Each agent requires the previous one to have completed.
3. **Field-level write ownership.** An agent may write only its own output fields (`SharedState.write_output` enforces this with `OwnershipError`).
4. **Agents never crash the pipeline.** `BaseAgent.run()` catches everything and converts it to an `AgentError` + `AgentStatus`.
5. **Single source of configuration.** All tunable values live in `config.py`; no magic numbers in agents.
6. **Independent development.** Every agent can be built and tested alone with `make_mock_state(up_to=AgentName.X)`.
7. **Stable contracts.** Enum values, schema field names, `RISK_FACTORS` and `DEFAULT_FEATURE_COLUMNS` are frozen. Changes go through section 10.

## 3. System overview

```
                      config.py  (get_config)
                           │ read-only
RawInput ─▶ Orchestrator ──┴──────────────────────────────────────────────┐
                │                                                         │
                ▼                                                         ▼
        ┌─────────────┐   ┌─────────────┐   ┌───────────────┐   ┌────────────┐   ┌────────────┐
        │  Ingestion  │──▶│  Detection  │──▶│ Investigation │──▶│    Risk    │──▶│  Response  │
        └─────────────┘   └─────────────┘   └───────────────┘   └────────────┘   └────────────┘
          writes events    writes detections  writes investigations writes risk_     writes responses
                                                                    assessments     + report
                           ◀──────────────  one SharedState object  ──────────────▶
```

| Component | Module | Responsibility |
|---|---|---|
| Config | `config.py` | Load, layer and validate settings |
| Core | `core/shared_state.py` | Enums, schemas, `SharedState`, `BaseAgent`, mock factory |
| Agents | `agents/*.py` | The five processing stages |
| Orchestrator | `orchestrator.py` | Run agents in order, retries, timeouts, stop rules |
| Web/API | `app/` | Flask UI/API, upload, persistence (SQLite) |
| ML | `ml/` | Training scripts and the trained model file |

## 4. Shared State

```
SharedState
├── run_id, schema_version, created_at, stage (PipelineStage)
├── raw_input        : RawInput                 (set by the Orchestrator / caller)
├── events           : List[LogEvent]           (written by Ingestion)
├── detections       : List[Detection]          (written by Detection)
├── investigations   : List[Investigation]      (written by Investigation)
├── risk_assessments : List[RiskAssessment]     (written by Risk)
├── responses        : List[ResponseAction]     (written by Response)
├── report           : Optional[Report]         (written by Response)
├── errors           : List[AgentError]         (appended through add_error)
├── run_log          : List[AgentRunRecord]     (appended by BaseAgent.run)
└── metadata         : Dict[str, Any]           (free-form; keys prefixed "<agent>.")
```

**Write ownership**

| Agent | May write | Reads |
|---|---|---|
| ingestion | `events` | `raw_input` |
| detection | `detections` | `events` |
| investigation | `investigations` | `events`, `detections` |
| risk | `risk_assessments` | `events`, `detections`, `investigations` |
| response | `responses`, `report` | everything upstream |

**Stage machine:** `created → ingested → detected → investigated → risk_scored → responded`, or `failed` when any agent returns `FAILED`.

**Serialization:** `to_dict()/from_dict()` on every schema, `SharedState.to_json()/from_json()`. Enums serialize as their lowercase string value; unknown keys are ignored on load (forward compatible). Round-trip equality is verified by the self-check in `shared_state.py`.

## 5. Communication workflow

1. The caller builds a `RawInput` (a `path` **or** `records`) and hands it to `Orchestrator.run()`.
2. The Orchestrator creates `SharedState(raw_input=...)`.
3. For each agent in `PIPELINE_ORDER` it calls `agent.run(state)`.
4. `BaseAgent.run()` does, in this order:
   1. `state.missing_inputs(name)`: if upstream has not completed, record `MISSING_INPUT` and stop.
   2. Call the agent's `process(state)`.
   3. Derive the status: `PARTIAL` if the agent added any error, `SKIPPED` if it had zero input and produced zero output (never for ingestion), otherwise `SUCCESS`.
   4. Convert `AgentFailure`, `ValidationError` or any other exception into an `AgentError` + `FAILED`.
   5. Append an `AgentRunRecord` and advance `state.stage`.
5. The Orchestrator inspects the last `run_log` entry and applies the policy below.

**Orchestrator policy (driven by `config.pipeline`)**

| Situation | Behaviour |
|---|---|
| `SUCCESS`, `PARTIAL`, `SKIPPED` | Continue to the next agent |
| `FAILED` and the agent's last error has `recoverable=True` and retries < `max_retries` | Re-run the same agent |
| `FAILED` otherwise and `continue_on_error = False` (default) | Stop. `state.stage = FAILED` |
| `FAILED` and `continue_on_error = True` | Keep going. Downstream agents will report `MISSING_INPUT` because `has_completed()` only counts SUCCESS/PARTIAL/SKIPPED. This mode exists to produce a full error log, not partial results |
| Agent exceeds `agent_timeout_seconds` | Orchestrator records `ErrorCode.TIMEOUT` (best effort; Python cannot force-kill a running thread) |

## 6. Error handling model

| Kind | How to signal | Result |
|---|---|---|
| Fatal, expected (missing model, unreadable file) | `raise AgentFailure(code, msg, recoverable=...)` | status `FAILED` |
| Recoverable, per record | `state.add_error(self.name, code, msg, recoverable=True)` and continue | status `PARTIAL` |
| Schema violation | `ValidationError` raised by a schema constructor | status `FAILED`, code `validation_error` |
| Unexpected bug | any other exception | status `FAILED`, code `internal_error`, traceback in `details` |
| Wrong field written | `OwnershipError` | caught by `run()` as an internal error |
| Empty input | not an error: write an empty list and return | status `SKIPPED` |

Rules: agents never `print`, `exit` or swallow exceptions silently; error messages must name the offending record or id.

## 7. Configuration management

Precedence, lowest to highest:

```
dataclass defaults < environment profile < JSON file < environment variables < overrides=
```

| Mechanism | Example |
|---|---|
| Profile | `SENTINEL_ENV=testing` (`development` default, `production`) |
| JSON file | `SENTINEL_CONFIG_FILE=conf.json` → `{"detection": {"confidence_threshold": 0.7}}` |
| Env var | `SENTINEL_FLASK__PORT=8000` (lists comma-separated or JSON, dicts JSON) |
| Code | `load_config(overrides={"risk": {...}})` (tests) |

Rules:
- Agents call `get_config()` (cached) or receive a config through `BaseAgent.__init__(config=...)`. They never read `os.environ` or files directly.
- Agents treat the config as **read-only**.
- `validate()` reports every problem at once as `ConfigError`. Production refuses the default `flask.secret_key`.
- `ensure_directories()` is an explicit call; importing `config.py` has no side effects.
- Frozen values: `RISK_FACTORS`, `SEVERITY_LEVELS`, `DEFAULT_FEATURE_COLUMNS`.
- New setting? File an ACR (section 10). Only the Lead edits `config.py`.

## 8. Naming conventions

| Item | Convention | Example |
|---|---|---|
| Files / modules / functions / variables | `snake_case` | `ingestion_agent.py` |
| Classes | `PascalCase`, agent classes end in `Agent` | `DetectionAgent` |
| Constants | `UPPER_SNAKE_CASE` | `PIPELINE_ORDER` |
| Enum members | `UPPER_SNAKE`; **values** lowercase `snake_case`, never renamed | `AttackType.PORT_SCAN = "port_scan"` |
| Private helpers | leading underscore | `_parse_line` |
| Agent file | `agents/<name>_agent.py` | `agents/risk_agent.py` |
| Test file | `tests/test_<name>_agent.py` | `tests/test_risk_agent.py` |
| IDs | `<prefix>-<12 hex>` via `new_id()` | `evt-3f9a1c2b7d10` |
| ID prefixes | `run evt det inv ra act rep` | |
| Timestamps | ISO-8601 UTC string via `utc_now_iso()`; naive input treated as UTC | `2026-11-19T10:00:01+00:00` |
| Config env vars | `SENTINEL_<SECTION>__<FIELD>` | `SENTINEL_DETECTION__CONFIDENCE_THRESHOLD` |
| Metadata keys | `<agent>.<key>` | `detection.model_hash` |
| Scores | risk 0–100, confidence/factors 0–1, priority 1 (urgent)–5 | |
| Protocols | lowercase | `tcp`, `udp`, `icmp` |
| Branches | `feature/<agent>-<topic>` | `feature/detection-model-loading` |

## 9. Ownership and testing strategy

Ownership details are in `project_structure.md`. Testing happens at three levels:

1. **Unit:** each agent test starts from `make_mock_state(up_to=AgentName.X)` and asserts only on X's output fields, status and errors.
2. **Contract:** after the agent runs, check the cross-agent invariants listed in `integration_contracts.md` section 7.
3. **Integration:** run the Orchestrator on the mock `RawInput`, expect stage `responded` and exactly one report.

## 10. Architecture Change Requests (ACR)

Changes to `config.py`, `core/shared_state.py`, enum values, schema fields, the pipeline order or the contracts require an ACR. Anyone may propose; only the Lead approves.

**Process**
1. Open an issue titled `ACR-<n>: <short title>` using the template below.
2. The Lead replies within one working day: approved, rejected, or alternative proposed.
3. The Lead implements the change, bumps `SCHEMA_VERSION` when a schema changes, and updates the three docs.
4. Everyone rebases before continuing.

**Versioning:** additive, backward compatible change (new optional field, new enum member) → minor bump. Rename, removal or semantic change → major bump and a migration note.

**Template**
```
ACR-<n>: <title>
Requested by:
Problem:                      (what is blocked or wrong)
Proposal:                     (exact field / setting / enum change)
Agents affected:
Backward compatible? yes/no
Workaround available now?
```

## 11. Decision log and known gaps

| # | Item | Decision / recommendation |
|---|---|---|
| D1 | Linear pipeline | Chosen for simplicity and deterministic debugging; no parallel agents in v1 |
| D2 | Stdlib-only core | Keeps `core/` importable anywhere and tests fast |
| D3 | Recommend-only response | Safety: `ResponseAction.automated` stays `False` |
| G1 | `_FEATURE_KEYS` in `shared_state.py` duplicates `DEFAULT_FEATURE_COLUMNS` in `config.py` | Both are used only for mocks vs. config; if either changes, change both. Candidate ACR: import one from the other |
| G2 | `Severity.from_score` has default thresholds that duplicate the config defaults | Risk agent must always pass `cfg.risk.severity_thresholds` |
| G3 | No automatic cross-agent referential check | Candidate ACR: add `SharedState.validate_integrity()`; until then use the invariants in `integration_contracts.md` section 7 |
| G4 | Timeout cannot kill a running agent | Documented best-effort behaviour |
