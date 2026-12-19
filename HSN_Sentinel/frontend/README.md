# Sentinel AI - Security Dashboard (frontend)

HTML + Bootstrap 5.3 + vanilla JS + Plotly 2.35 (all from CDN). Jinja templates; no build step.
Presentation only: no business logic, no changes to Flask routes.

## Files
```
frontend/templates/   base.html + dashboard, network, threats, investigations, response, reports
frontend/static/css/  sentinel.css            (single dark theme)
frontend/static/js/   config.js               <- ONLY place to adapt to Person 11's API
                      api.js                  data loading + joining for display
                      mock-data.js            MOCK data (used only when the API is unreachable)
                      ui.js, charts.js        shared helpers (escaping, tables, incident drawer, Plotly theme)
                      dashboard.js network.js threats.js investigations.js response.js reports.js
```

## Connection to Person 11's API (integrated)
`api.js` reads the newest run (`GET /api/runs?limit=1`, or `?run=<run_id>`), then pages through (limit 200, cap `maxRows`)
`/api/events`, `/detections`, `/investigations`, `/responses`, `/incidents`, `/alerts` with `run_id`, plus
`/api/reports/<run_id>`, `/api/dashboard/stats`, `/api/risk-assessments`, `/api/agent-runs`, and `/api/errors`,
and joins them for display. Paths live in `config.js`. The backend also provides `GET /api/runs/<run_id>`
for direct run selection.

Person 11's `app/__init__.py` is `Flask(__name__)` with **no page routes and no template/static folders**, so the six pages are
not served yet. One of these is needed (I did not touch their routes):
The routes are `/`, `/network`, `/threats`, `/investigations`, `/response`, and `/reports`.

## Known limits of the current API
- Risk assessment records are loaded from `/api/risk-assessments`, including score, severity, rank, factors and rationale.
- Pipeline run records and agent errors are loaded from `/api/agent-runs` and `/api/errors`.
- `/api/reports/<id>` returns the Supervisor report (summary + totals); title/findings/files appear only if present.
- Incident status is the analyst `triage_status` (open / acknowledged / resolved / false_positive).
- Read-only: no triage/approval buttons, because the API has no write endpoints.

## Data source
`config.js -> dataSource`: `auto` (API, else labelled mock) | `api` | `mock`. URL overrides: `?source=mock`, `?source=api`, `?run=<run_id>`.
Whenever mock data is shown, the page displays an orange "MOCK DATA" pill and banner.

## Derived values (documented)
- Incident = one Detection joined with its Investigation, RiskAssessment and ResponseActions.
- Live: incident status = `triage_status` from the API. Mock only: derived from `ResponseAction.status`.
- Severity, risk score, rank are shown exactly as the Risk agent produced them.

## Security note
Log fields are attacker-controlled. All dynamic values pass through `esc()` in `ui.js`; never build HTML from raw data.
