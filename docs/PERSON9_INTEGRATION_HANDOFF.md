# Person 9 Integration Handoff — Supervisor Agent

## What is included

This delivery combines the supplied project baseline (Persons 1–5), the supplied Investigation Agent (Person 7), the supplied Response Agent (Person 8), and the Person 9 Supervisor Agent.

The Supervisor is integrated as a **post-response coordinator**. It is invoked after the existing pipeline has attempted the Response stage and receives the same `SharedState` object.

## Why this is not registered as a sixth BaseAgent stage

The supplied v1.0.0 architecture contract currently defines the linear pipeline as:

`Ingestion → Detection → Investigation → Risk → Response`

The supplied `AgentName`, `OUTPUT_FIELDS`, `STAGE_AFTER`, and `SharedState.write_output()` contract do not define a `SUPERVISOR` owner or a Supervisor-owned output field. The `report` field is owned by the Response Agent. Registering a sixth formal stage would require changes to architecture-owned files and contracts, which are outside Person 9's ownership and require the Lead Architect's approval through an Architecture Change Request (ACR).

To preserve all team members' work, this delivery does not modify `core/shared_state.py`, `config.py`, `architecture.md`, `integration_contracts.md`, the pipeline implementation, or any other agent's logic.

## Exact integration call

Place the following immediately after the existing Response Agent has run (or after the orchestrator returns a state whose Response stage has been attempted):

```python
from agents.supervisor_agent import SupervisorAgent

# `state` is the SharedState produced by the existing pipeline.
SupervisorAgent(config=cfg).run(state)

# Supervisor outputs are available without changing state.report:
status = state.metadata["supervisor.workflow_status"]
final_report = state.metadata["supervisor.final_report"]
report_paths = state.metadata["supervisor.output_paths"]
```

The Supervisor deliberately analyzes missing/failed/partial upstream stages instead of refusing to run, because resolving incomplete workflow states is one of its responsibilities.

## Ownership and outputs

- Reads all upstream results without changing them.
- Writes only `state.metadata` keys beginning with `supervisor.`.
- Leaves Person 8's `state.report` untouched.
- Writes separate Supervisor report files under the configured reports directory, in a `supervisor/` subdirectory for the run.
- Does not execute response recommendations. Recommendations remain proposals.

## Test command

From this directory (`sentinel_ai/`):

```bash
python -m pytest -q
```

Person 9 focused tests:

```bash
python -m unittest tests.test_supervisor_agent -v
```

## ACR needed for a formal sixth stage

If the Lead Architect approves a formal Supervisor stage, the Lead Architect should update and review the following architecture-owned contracts:

1. Add `AgentName.SUPERVISOR` and its status/stage mapping.
2. Define the Supervisor's permitted output ownership, or explicitly approve metadata-only outputs as the official contract.
3. Add Supervisor to the documented pipeline order after Response.
4. Define whether the Supervisor report is metadata-only or a separate schema field; do not silently reassign `state.report` from Person 8.
5. Update orchestrator construction and integration tests.
6. Update the architecture and integration-contract documents and schema/version notes.

Until that ACR is approved, the post-response integration above is the non-breaking implementation supported by the supplied contract.

## Scope note

The supplied base archive contains Persons 1–5; the supplied additional archives contain Persons 7 and 8. Person 6 and any separate Risk Agent implementation were not included in the supplied archives. This package preserves the documented interfaces and includes the modules that were actually supplied; it does not invent missing team members' modules.
