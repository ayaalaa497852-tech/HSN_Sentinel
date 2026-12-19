# Person 9 — Sentinel AI Supervisor Agent

## Scope and compatibility

This module implements the Supervisor Agent against the supplied Shared State and integration contract v1.0.0. The current contract has no `AgentName.SUPERVISOR`, no Supervisor-owned SharedState field, and assigns `state.report` to Person 8's Response Agent. Therefore this implementation:

- Runs **after** `ResponseAgent`.
- Does not inherit `BaseAgent` and does not add an enum value.
- Does not modify `core/shared_state.py`, the pipeline order, or any other agent.
- Reads all agent outputs as read-only.
- Writes only JSON-safe metadata keys prefixed `supervisor.`.
- Creates separate `supervisor_report.json`, `supervisor_report.md`, and `supervisor_report.html` files; it never overwrites Person 8's `report.*`.

This is the non-breaking integration path supported by the current contracts. Making Supervisor a formal sixth pipeline stage or changing report ownership requires Person 1's ACR approval.

## Files

```text
agents/
└── supervisor_agent/
    ├── __init__.py
    ├── supervisor.py
    └── report_generator.py
tests/
└── test_supervisor_agent.py
```

## Installation

Copy `agents/supervisor_agent/` into the existing `sentinel_ai/agents/` folder. Copy `tests/test_supervisor_agent.py` into `sentinel_ai/tests/`. Do not replace any existing files.

No new third-party dependencies are required. The module uses Python standard-library modules and the project's existing `core.shared_state` and `config` modules. Python 3.10+ is recommended to match the project contract.

## Execution

Run only after the upstream pipeline has completed, including Person 8's Response Agent:

```python
from agents.supervisor_agent import SupervisorAgent

# `state` is the SharedState returned by the existing pipeline.
SupervisorAgent(config=cfg).run(state)

print(state.metadata["supervisor.workflow_status"])
print(state.metadata["supervisor.output_paths"])
```

Typical integration placement:

```python
ResponseAgent(config=cfg).run(state)
# Check Response Agent's run status before proceeding.
SupervisorAgent(config=cfg).run(state)
```

Do not add Supervisor to `PIPELINE_ORDER` unless Person 1 approves an ACR and updates the shared contracts.

## Responsibilities

1. Validates unique event/detection IDs and event references.
2. Checks detection-to-investigation and detection-to-risk cardinality.
3. Checks investigation event traceability and risk/investigation links.
4. Validates response assessment references and recommendation-only safety.
5. Checks Response Agent report presence, run ID, and totals.
6. Tracks missing, failed, partial, and skipped workflow stages.
7. Aggregates detections, investigation findings, risk severity, response recommendations, and event evidence into incident records.
8. Generates a machine-readable JSON report plus Markdown and HTML versions.

## Output metadata

- `supervisor.workflow_status`: `completed`, `partial`, `incomplete`, or `blocked`.
- `supervisor.validation`: validation result, errors, warnings, and stage counts.
- `supervisor.incidents`: incident records with detection, investigation, assessment, event, and response IDs.
- `supervisor.final_report`: comprehensive security report data.
- `supervisor.output_paths`: paths to the three Supervisor report files.
- `supervisor.started_at`, `supervisor.finished_at`, `supervisor.version`.

The Supervisor does not alter `state.report`, `state.responses`, or any upstream agent's output.

## Tests

From the `sentinel_ai/` project root:

```bash
python -m unittest tests.test_supervisor_agent -v
```

The tests cover a complete mock workflow, report creation, no-overwrite guarantees, broken event references, missing investigation output, incomplete workflow handling, integration with the real Person 8 Response Agent, and unsafe run IDs.

## Limitations / integration note

The module cannot add itself to `BaseAgent.run()` or `state.run_log` because `AgentName` has no Supervisor member and the schema enforces enum conversion. It records its own lifecycle in `supervisor.started_at` / `supervisor.finished_at` metadata. If the Lead Architect approves a formal Supervisor stage, Person 1 must update the enum, output ownership, stage map, pipeline order, and contracts; this module can then be adapted to that approved interface.
