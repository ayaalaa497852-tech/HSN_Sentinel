/*
 * Sentinel AI dashboard - the ONE place to adapt the frontend to Person 11's API.
 *
 * Real API (read-only, every response is { "data": ... }): GET /api/runs (newest first), /api/events,
 * /api/detections, /api/investigations, /api/responses, /api/incidents, /api/alerts, /api/reports/<run_id>,
 * /api/dashboard/stats. List endpoints take run_id, limit (1..200) and offset. api.js combines them for ONE run
 * (the newest, or ?run=<run_id>) into the SharedState-shaped object the pages use.
 *
 * dataSource:  "auto"  -> try the API, fall back to clearly labelled mock data if it is unreachable
 *              "api"   -> API only (show an error, never mock)
 *              "mock"  -> mock only (offline UI work)
 * Override from the URL for quick checks:  ?source=mock   ?source=api   ?run=run-abc123
 */
window.SENTINEL_CONFIG = {
  apiBase: "/api",
  endpoints: {
    runs: "/runs", events: "/events", detections: "/detections", investigations: "/investigations",
    responses: "/responses", incidents: "/incidents", alerts: "/alerts", reports: "/reports", stats: "/dashboard/stats",
    riskAssessments: "/risk-assessments", agentRuns: "/agent-runs", errors: "/errors"
  },
  pageSize: 200,                      // server maximum
  maxRows: 5000,                      // safety cap per list (the UI says so when data is truncated)
  dataSource: "api",
  refreshSeconds: 0,                 // 0 disables auto refresh
  requestTimeoutMs: 6000
};
