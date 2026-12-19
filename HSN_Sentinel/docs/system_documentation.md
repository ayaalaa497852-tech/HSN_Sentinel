# Sentinel AI system documentation

**Person 13 · QA, deployment and documentation · December 2026**

Sentinel AI analyzes previously captured flow records. It turns input into typed evidence, flags candidate incidents, links related events and presents recommendations for analyst review. The Flask dashboard reads stored runs from SQLite. The QA runner in this submission exercises the supplied components on local data.

## Workflow and ownership

```mermaid
flowchart LR
    CSV[Local CSV] --> M[Monitor]
    M --> D[Detection and ML model]
    D --> I[Investigation]
    I --> R[Temporary Risk bridge]
    R --> A[Response]
    A --> S[Supervisor]
    S --> DB[(SQLite repository)]
    DB --> API[Read-only Flask API]
    API --> WEB[Flask dashboard]
```

Each core agent reads and updates the same `core.shared_state.SharedState`. Its public `run(state)` method records status, duration, input/output counts and structured errors. `run_id` identifies one run. The QA runner invokes the supplied agents in order and stops invoking downstream stages after a failed agent. Supervisor still analyzes the resulting state. The submitted archives provide a temporary Risk bridge in `examples/response_risk_bridge.py`. A standalone team Risk Agent and an application orchestrator are pending.

| Stage | Reads | Writes and handoff |
| --- | --- | --- |
| Monitor | `raw_input` with a local flow CSV or flow records | `events` with unique `event_id`, normalized fields and the nine detection features. Invalid records can produce recoverable errors. |
| Detection | Events and `ml/models/detector.joblib` | `detections` linked by `event_ids` and preliminary alerts in `metadata["detection.alerts"]`. |
| Investigation | Events and detections | `investigations` with `detection_id`, related event IDs, timeline, findings and available indicators. |
| Temporary Risk | Detections, investigations and configuration | `risk_assessments` with score, severity, factor values and rank. Unmeasured factors use neutral defaults. |
| Response | Risk assessments and linked evidence | Proposed `responses` referencing `assessment_id`, plus `state.report` and files on disk. |
| Supervisor | All upstream outputs and run records | Validation, workflow status, final incidents and a comprehensive report under `metadata["supervisor.*"]`, plus report files. |
| Persistence | Final or partial state | `SentinelRepository.save_state(state)` stores related records in one transaction. |
| Presentation | SQLite through Flask | Six pages present events, incidents, evidence, recommendations and reports. |

The model expects `duration`, `bytes_in`, `bytes_out`, `src_port`, `dst_port`, `failed_logins_1m`, `conn_count_1m`, `unique_dst_ports_1m` and `error_rate_1m`, in that order. The bundle contains preprocessing, a Random Forest classifier and an Isolation Forest anomaly estimator. The model's internal attack threshold and the Detection Agent's confidence threshold are separate gates. The assembled QA configuration uses Person 6's confidence threshold of 0.2. Detection alert severity is preliminary. The Risk stage provides the ranked assessment referenced by Response.

SQLite records are scoped by `run_id`. The evidence chain is `event_id → detection_id → investigation_id / assessment_id → action_id`. Incidents tie these records together for the reader. If an input fails, inspect `run_log`, `errors`, and Supervisor validation. The Supervisor can report `completed`, `partial`, `incomplete` or `blocked`.

## Flask interfaces

Successful API responses contain a `data` member. List endpoints that support pagination return `limit` and `offset`. The accepted limit is 1–200 and the default is 50. Errors include a machine-readable `error.code` and a user-facing `error.message`.

| GET path | Returns |
| --- | --- |
| `/api/health` | Flask and database health |
| `/api/runs`, `/api/runs/<id>` | Run selection and counts |
| `/api/dashboard/stats?run_id=<id>` | Counters and breakdowns for a run |
| `/api/events`, `/api/detections`, `/api/alerts` | Source events, model flags and preliminary alerts |
| `/api/incidents`, `/api/incidents/<id>?run_id=<id>` | Incidents and linked evidence |
| `/api/investigations`, `/api/risk-assessments?run_id=<id>` | Correlation and scored assessments |
| `/api/responses` | Proposed or reviewed recommendations |
| `/api/reports/<id>` | Supervisor report document |
| `/api/runs/<id>/agent-runs`, `/api/runs/<id>/errors` | Execution log and structured errors |

The UI is read-only. The QA runner writes an isolated demo database and does not execute response recommendations. It produces the Response report and the Supervisor report as distinct outputs. The Dashboard's **LIVE API** label indicates where records were retrieved. A seeded run can display that label because Flask is serving the fixture from SQLite.

## Static Cloud submission

The supplied Cloud archive contains a browser-only URL-text scorer, configuration exporter, synthetic SOC simulation and same-origin request timer. Its static assets run under a local HTTP server or the supplied Firebase Hosting deployment. The static SOC page keeps its own simulated counts and has no connection to the Flask database or agents. The Firebase check and browser results are recorded in the [test report](testing_report.md).

See the [installation guide](installation_guide.md) for assembly and commands, and the [user guide](user_guide.md) for the presentation.
