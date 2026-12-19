/*
 * Sentinel AI dashboard - data layer.
 *  1. load()   : fetch a SharedState-shaped document from the API (or labelled mock data).
 *  2. buildViewModel(): join the lists for display (incident = detection + investigation + risk + actions).
 *
 * This file only RESHAPES data for presentation. Scores, severities, ranks, detections and actions are all
 * produced by the backend agents and are shown as received. No business logic lives here.
 */
(function () {
  "use strict";
  const CFG = window.SENTINEL_CONFIG;
  const params = new URLSearchParams(window.location.search);

  function sourceMode() {
    const q = params.get("source");
    return q === "mock" || q === "api" || q === "auto" ? q : CFG.dataSource;
  }

  function apiUrl(path) { return CFG.apiBase.replace(/\/$/, "") + path; }

  async function fetchJson(url) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), CFG.requestTimeoutMs);
    try {
      const res = await fetch(url, { headers: { Accept: "application/json" }, signal: ctl.signal });
      if (!res.ok) throw new Error("HTTP " + res.status + " from " + url);
      return await res.json();
    } finally { clearTimeout(timer); }
  }

  function normalizeState(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Unexpected API response: expected a SharedState object");
    const s = raw.state && typeof raw.state === "object" ? raw.state : raw;
    ["events", "detections", "incidents", "investigations", "risk_assessments", "responses", "errors", "run_log"].forEach((k) => {
      if (!Array.isArray(s[k])) s[k] = [];
    });
    s.metadata = s.metadata && typeof s.metadata === "object" ? s.metadata : {};
    return s;
  }

  // ---- live API adapter (Person 11): every response is { data: ..., limit?, offset? } ----
  async function getData(path, query) {
    const qs = query ? "?" + new URLSearchParams(query).toString() : "";
    const body = await fetchJson(apiUrl(path) + qs);
    if (!body || body.data === undefined) throw new Error("Unexpected API response from " + path + " (missing 'data')");
    return body.data;
  }

  /** Follow limit/offset until a short page comes back (server max page = 200) or CFG.maxRows is reached. */
  async function getAll(path, runId) {
    const page = CFG.pageSize, out = [];
    while (out.length < CFG.maxRows) {
      const rows = await getData(path, { run_id: runId, limit: page, offset: out.length });
      if (!Array.isArray(rows)) throw new Error("Expected a list from " + path);
      out.push.apply(out, rows);
      if (rows.length < page) break;
    }
    return out;
  }

  async function loadLive(runId) {
    const E = CFG.endpoints;
    let run = null;

    // If the user explicitly selected a run, never silently switch to another run.
    if (runId) {
      run = await getData(E.runs + "/" + encodeURIComponent(runId)).catch(() => null);

      if (!run) {
        throw new Error("Requested run was not found: " + runId);
      }
    } else {
      // No explicit run selected: use the latest available run.
      const runs = await getData(E.runs, { limit: 1 });
      run = runs[0] || null;
    }

    if (!run) throw new Error("The database contains no runs yet");

    const id = run.run_id;
    const [events, detections, investigations, risk, responses, incidents, alerts, stats, report, runLog, errors] = await Promise.all([
      getAll(E.events, id), getAll(E.detections, id), getAll(E.investigations, id),
      getAll(E.riskAssessments, id), getAll(E.responses, id), getAll(E.incidents, id), getAll(E.alerts, id),
      getData(E.stats, { run_id: id }).catch(() => null),
      getData(E.reports + "/" + encodeURIComponent(id)).catch(() => null),
      getData(E.agentRuns, { run_id: id }).catch(() => []),
      getData(E.errors, { run_id: id }).catch(() => [])
    ]);

    const triage = {};
    incidents.forEach((i) => { triage[i.detection_id] = i.triage_status; });

    return {
      run_id: id, stage: run.stage, created_at: run.created_at, events: events, detections: detections,
      investigations: investigations, risk_assessments: risk, responses: responses, incidents: incidents, report: report,
      errors: errors, run_log: runLog,
      metadata: { "detection.alerts": alerts, "frontend.triage": triage, "frontend.stats": stats, "frontend.run": run }
    };
  }

  /** Resolves to { state, source: "live"|"mock", error: string|null } */
  async function load() {
    const mode = sourceMode();
    const runId = params.get("run");

    if (mode === "mock") {
      return { state: normalizeState(window.SentinelMock.buildState()), source: "mock", error: null };
    }

    try {
      return { state: normalizeState(await loadLive(runId)), source: "live", error: null };
    } catch (err) {
      if (mode === "api") {
        return { state: null, source: "error", error: String(err.message || err) };
      }
      return { state: normalizeState(window.SentinelMock.buildState()), source: "mock", error: String(err.message || err) };
    }
  }

  // ---------------------------------------------------------------- view model
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

  function deriveStatus(actions) {
    if (actions.some((a) => a.status === "executed")) return "contained";
    if (actions.some((a) => a.status === "approved")) return "responding";
    if (actions.length && actions.every((a) => a.status === "rejected")) return "dismissed";
    return "open";
  }

  function buildViewModel(state) {
    const evById = new Map(state.events.map((e) => [e.event_id, e]));
    const incidentByDet = new Map((state.incidents || []).map((i) => [i.detection_id, i]));
    const invByDet = new Map(state.investigations.map((i) => [i.detection_id, i]));
    const raByDet = new Map(state.risk_assessments.map((a) => [a.detection_id, a]));
    const actsByRa = new Map();

    state.responses.forEach((a) => {
      (actsByRa.get(a.assessment_id) || actsByRa.set(a.assessment_id, []).get(a.assessment_id)).push(a);
    });

    const alertSev = new Map(((state.metadata || {})["detection.alerts"] || []).map((a) => [a.detection_id, a]));
    const triage = (state.metadata || {})["frontend.triage"] || {};

    const incidents = state.detections.map((d) => {
      const inv = invByDet.get(d.detection_id) || null;
      const ra = raByDet.get(d.detection_id) || null;
      const actions = ra ? (actsByRa.get(ra.assessment_id) || []).slice().sort((a, b) => a.priority - b.priority) : [];
      const ids = inv && inv.related_event_ids.length ? inv.related_event_ids : d.event_ids;
      const events = ids.map((id) => evById.get(id)).filter(Boolean);
      const seed = d.event_ids.map((id) => evById.get(id)).filter(Boolean)[0] || events[0] || {};

      return {
        id: d.detection_id, incidentId: (incidentByDet.get(d.detection_id) || {}).incident_id || d.detection_id, detection: d, investigation: inv, assessment: ra, actions: actions, events: events,
        attackType: d.attack_type, confidence: d.confidence,
        severity: (ra && ra.severity) || alertSev.get(d.detection_id) || "info",
        riskScore: ra ? ra.risk_score : null, rank: ra ? ra.rank : 0,
        srcIp: seed.src_ip || null, dstIp: seed.dst_ip || null, dstPort: seed.dst_port != null ? seed.dst_port : null,
        host: seed.host || (inv && inv.affected_hosts[0]) || null, user: seed.user || (inv && inv.affected_users[0]) || null,
        protocol: seed.protocol || null, firstSeen: (events[0] || seed).timestamp || d.detected_at,
        detectedAt: d.detected_at, status: triage[d.detection_id] || deriveStatus(actions)
      };
    });

    incidents.sort((a, b) => (a.rank || 1e9) - (b.rank || 1e9) || (b.riskScore || 0) - (a.riskScore || 0) || (a.detectedAt < b.detectedAt ? 1 : -1));

    const count = (arr, fn) => arr.reduce((m, x) => {
      const k = fn(x);
      m[k] = (m[k] || 0) + 1;
      return m;
    }, {});

    const attackedEventIds = new Set(state.detections.flatMap((d) => d.event_ids || []));

    return {
      runId: state.run_id, stage: state.stage, createdAt: state.created_at, state: state,
      events: state.events, incidents: incidents, report: state.report || null, errors: state.errors, runLog: state.run_log,
      byAttack: count(incidents, (i) => i.attackType),
      bySeverity: count(incidents, (i) => i.severity),
      byStatus: count(incidents, (i) => i.status),
      attackedEventIds: attackedEventIds,
      kpi: {
        incidents: incidents.length,
        critical: incidents.filter((i) => i.severity === "critical").length,
        open: incidents.filter((i) => i.status === "open").length,
        events: state.events.length,
        flaggedEvents: attackedEventIds.size,
        actions: state.responses.length,
        pendingActions: state.responses.filter((a) => a.status === "proposed").length
      },
      incidentById: new Map(incidents.map((i) => [i.id, i]))
    };
  }

  /** Bucket events by time for the network charts. */
  function networkSeries(vm, bucketMinutes) {
    const ev = vm.events;
    if (!ev.length) return { x: [], total: [], flagged: [], bytesIn: [], bytesOut: [] };

    const size = (bucketMinutes || 5) * 60000;
    const t = ev.map((e) => Date.parse(e.timestamp)).filter((v) => !isNaN(v));
    const lo = Math.floor(Math.min.apply(null, t) / size) * size;
    const hi = Math.floor(Math.max.apply(null, t) / size) * size;
    const n = (hi - lo) / size + 1;

    const out = {
      x: [],
      total: new Array(n).fill(0),
      flagged: new Array(n).fill(0),
      bytesIn: new Array(n).fill(0),
      bytesOut: new Array(n).fill(0)
    };

    for (let i = 0; i < n; i++) out.x.push(new Date(lo + i * size).toISOString());

    ev.forEach((e) => {
      const ts = Date.parse(e.timestamp);
      if (isNaN(ts)) return;
      const i = Math.floor((ts - lo) / size);
      out.total[i]++;
      out.bytesIn[i] += e.bytes_in || 0;
      out.bytesOut[i] += e.bytes_out || 0;
      if (vm.attackedEventIds.has(e.event_id)) out.flagged[i]++;
    });

    return out;
  }

  function topBy(vm, keyFn, valueFn, limit) {
    const m = new Map();

    vm.events.forEach((e) => {
      const k = keyFn(e);
      if (k == null || k === "") return;

      const cur = m.get(k) || { key: k, events: 0, value: 0, flagged: 0 };
      cur.events++;
      cur.value += valueFn(e);
      if (vm.attackedEventIds.has(e.event_id)) cur.flagged++;
      m.set(k, cur);
    });

    return Array.from(m.values()).sort((a, b) => b.value - a.value || b.events - a.events).slice(0, limit || 8);
  }

  window.Sentinel = Object.assign(window.Sentinel || {}, {
    SEV_ORDER: SEV_ORDER,
    sourceMode: sourceMode,
    api: { load: load },
    model: { build: buildViewModel, networkSeries: networkSeries, topBy: topBy }
  });
})();
