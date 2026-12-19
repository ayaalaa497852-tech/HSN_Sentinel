# Sentinel AI — Project Structure

**Owner:** Person 1 (Lead Architect) · See also [`architecture.md`](architecture.md), [`integration_contracts.md`](integration_contracts.md)

---

## 1. Folder layout

```
sentinel_ai/                      <- project root (run everything from here)
├── config.py                     [Lead]  central configuration
├── orchestrator.py               [Integration owner]  runs the 5 agents in order
├── main.py                       [Integration owner]  CLI / entry point (optional)
├── requirements.txt              [Lead]  third-party deps, pinned
│
├── core/                         [Lead]  FROZEN shared foundation
│   ├── __init__.py               empty (marks the package)
│   └── shared_state.py           enums, schemas, SharedState, BaseAgent, mock factory
│
├── agents/                       one file per agent, each with ONE owner
│   ├── __init__.py
│   ├── ingestion_agent.py        [Ingestion owner]      class IngestionAgent
│   ├── detection_agent.py        [Detection owner]      class DetectionAgent
│   ├── investigation_agent.py    [Investigation owner]  class InvestigationAgent
│   ├── risk_agent.py             [Risk owner]           class RiskAgent
│   └── response_agent.py         [Response owner]       class ResponseAgent
│
├── app/                          [UI/API owner]  Flask app, templates, static, persistence
│   ├── __init__.py
│   ├── routes.py
│   └── templates/
│
├── ml/                           [Detection owner]
│   ├── training/                 training scripts and notebooks
│   └── models/                   detector.joblib (path from config.paths.models_dir)
│
├── data/
│   ├── samples/                  small sample logs for demos and tests
│   └── sentinel.db               created at runtime (SQLite)
│
├── reports/                      generated reports, one subfolder per run_id
├── logs/                         sentinel.log
│
├── tests/
│   ├── test_<name>_agent.py      each owner tests their own agent
│   ├── test_core.py              [Lead] schemas, SharedState, BaseAgent
│   └── test_integration.py       [Integration owner] full pipeline
│
└── docs/
    ├── architecture.md           [Lead]
    ├── project_structure.md      [Lead]
    └── integration_contracts.md  [Lead]
```

Runtime folders (`data/`, `reports/`, `logs/`, `ml/models/`) are created by `cfg.ensure_directories()`; add `reports/`, `logs/`, `data/sentinel.db` and `ml/models/*.joblib` to `.gitignore`.

## 2. File ownership and boundaries

| Path | Owner | Others may |
|---|---|---|
| `config.py` | Lead | read only; request changes via ACR |
| `core/shared_state.py`, `core/__init__.py` | Lead | read only; request changes via ACR |
| `docs/*.md` | Lead | propose edits by pull request |
| `agents/ingestion_agent.py` | Ingestion owner | nobody else edits |
| `agents/detection_agent.py`, `ml/` | Detection owner | nobody else edits |
| `agents/investigation_agent.py` | Investigation owner | nobody else edits |
| `agents/risk_agent.py` | Risk owner | nobody else edits |
| `agents/response_agent.py` | Response owner | nobody else edits |
| `orchestrator.py`, `main.py`, `tests/test_integration.py` | Integration owner | follow contract section 6 |
| `app/` | UI/API owner | consume `SharedState.to_dict()` only |
| `tests/test_<name>_agent.py` | that agent's owner | |

> Suggested mapping (adjust to your team): Person 2 Ingestion, Person 3 Detection + ML, Person 4 Investigation, Person 5 Risk, Person 6 Response. The Orchestrator and Flask app go to whoever has capacity, otherwise the Lead.

## 3. Boundary rules

1. **Dependency direction:** `agents/*` → `core`, `config`. `orchestrator` → `agents`, `core`, `config`. `app` → `orchestrator`, `core`, `config`. Nothing imports upward or sideways.
2. **Agents never import other agents.** All data exchange goes through `SharedState`.
3. **Only the Lead edits** `config.py` and `core/`.
4. **An agent writes only its own output fields** (`OUTPUT_FIELDS`).
5. **No hard-coded paths or thresholds.** Use `cfg.resolve_path(...)`, `cfg.model_path()` and the config sections.
6. **No global state, no `print`, no `sys.exit`** inside agents; use `state.add_error` or `AgentFailure`.
7. **Third-party libraries** (pandas, scikit-learn, joblib, Flask) are allowed in `agents/`, `ml/` and `app/` only, never in `core/` or `config.py`. List them in `requirements.txt` through the Lead.
8. **Imports** use absolute paths from the root: `from core.shared_state import BaseAgent, AgentName`, `from config import get_config`.

## 3b. Naming

Files `snake_case.py`, classes `PascalCase` (agent classes end in `Agent`), IDs `<prefix>-<hex>`, timestamps ISO-8601 UTC. Full table in `architecture.md` section 8.

## 4. Working agreements

- **Branches:** `feature/<agent>-<topic>`, merged to `main` by pull request with at least one review.
- **Definition of done for an agent:** class inherits `BaseAgent`, implements only `process()`, passes its unit tests starting from `make_mock_state(up_to=...)`, and satisfies the checklist in its section of `integration_contracts.md`.
- **Interface changes** never happen silently: open an ACR (`architecture.md` section 10).
- **Integration:** merge order follows the pipeline (Ingestion first). Run `tests/test_integration.py` before each merge to `main`.

## 5. Common commands

```bash
python config.py                      # print the effective configuration
python -m core.shared_state           # self-check of schemas and round-trip
SENTINEL_ENV=testing pytest tests/    # run tests with the testing profile
```
