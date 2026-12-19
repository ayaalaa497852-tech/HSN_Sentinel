/*
 * Sentinel AI dashboard - shared UI helpers.
 * SECURITY: log fields (users, hosts, raw text...) are attacker-influenced. Every dynamic value that goes
 * into HTML MUST pass through esc(). Never concatenate raw data into innerHTML.
 */
(function () {
  "use strict";
  const S = (window.Sentinel = window.Sentinel || {});
  const CFG = window.SENTINEL_CONFIG;

  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (v) => (v == null ? "" : String(v).replace(/[&<>"']/g, (c) => ESC[c]));
  const $ = (sel, root) => (root || document).querySelector(sel);
  const pretty = (s) => (s ? String(s).replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()) : "-");

  const ATTACK_COLORS = {
    brute_force: "#ff4d6d", dos: "#ff9f43", port_scan: "#f7d154", malware: "#b3122b",
    data_exfiltration: "#ff8a97", privilege_escalation: "#fb7185", anomaly: "#9a8d95", phishing: "#34d399", unknown: "#94a3b8"
  };
  const SEV_COLORS = { critical: "#ff4d6d", high: "#ff9f43", medium: "#f7d154", low: "#4ade80", info: "#9a8d95" };
  const STATUS_LABEL = { open: "Open", responding: "Responding", contained: "Contained", dismissed: "Dismissed", acknowledged: "Acknowledged", resolved: "Resolved", false_positive: "False positive" };
  const STATUS_COLORS = { open: "#ff4d6d", responding: "#9a8d95", contained: "#4ade80", dismissed: "#7f8ca6", acknowledged: "#f7d154", resolved: "#4ade80", false_positive: "#7f8ca6" };

  function fmtTime(iso, withDate) {
    const d = new Date(iso); if (isNaN(d)) return esc(iso || "-");
    const t = d.toLocaleTimeString([], { hour12: false });
    return withDate ? d.toLocaleDateString([], { month: "short", day: "2-digit" }) + " " + t : t;
  }
  function fmtBytes(n) {
    n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : n.toFixed(0)) + " " + u[i];
  }
  const pct = (v) => Math.round((Number(v) || 0) * 100) + "%";

  const sevBadge = (s) => '<span class="sev sev-' + esc(s) + '">' + esc(s) + "</span>";
  const statusBadge = (s) => '<span class="st st-' + esc(s) + '">' + esc(STATUS_LABEL[s] || s) + "</span>";
  const chips = (obj) => Object.keys(obj).filter((k) => obj[k] != null && obj[k] !== "").map((k) => '<span class="chip"><span class="k">' + esc(k) + "</span>" + esc(obj[k]) + "</span>").join("");
  const empty = (msg) => '<div class="sn-empty">' + esc(msg) + "</div>";

  // ------------------------------------------------------------------ incident renderers (shared)
  function renderOverview(inc) {
    const d = inc.detection, ra = inc.assessment;
    const factors = ra ? Object.keys(ra.factors).map((k) =>
      '<div class="mb-2"><div class="d-flex justify-content-between small"><span>' + esc(pretty(k)) + '</span><span class="mono">' + esc(ra.factors[k]) +
      '</span></div><div class="bar"><span style="width:' + Math.round(Math.min(1, Math.max(0, ra.factors[k])) * 100) + '%"></span></div></div>').join("") : empty("No risk assessment");
    const expl = Object.keys(d.explanation || {}).length ? chips(d.explanation) : '<span class="text-muted">None</span>';
    return '<dl class="kv mb-3">' +
      "<dt>Incident</dt><dd class=\"mono\">" + esc(inc.id) + "</dd>" +
      "<dt>Type</dt><dd>" + esc(pretty(inc.attackType)) + "</dd>" +
      "<dt>Severity</dt><dd>" + sevBadge(inc.severity) + (inc.riskScore != null ? ' <span class="score ms-2">' + esc(inc.riskScore) + "/100</span>" : "") + (inc.rank ? ' <span class="text-muted ms-2">rank #' + esc(inc.rank) + "</span>" : "") + "</dd>" +
      "<dt>Status</dt><dd>" + statusBadge(inc.status) + "</dd>" +
      "<dt>Detection confidence</dt><dd>" + pct(inc.confidence) + " &middot; anomaly " + esc(d.anomaly_score) + "</dd>" +
      "<dt>Source</dt><dd class=\"mono\">" + esc(inc.srcIp || "-") + "</dd>" +
      "<dt>Destination</dt><dd class=\"mono\">" + esc(inc.dstIp || "-") + (inc.dstPort != null ? ":" + esc(inc.dstPort) : "") + (inc.protocol ? " / " + esc(inc.protocol) : "") + "</dd>" +
      "<dt>Host / user</dt><dd>" + esc(inc.host || "-") + " / " + esc(inc.user || "-") + "</dd>" +
      "<dt>First seen</dt><dd>" + fmtTime(inc.firstSeen, true) + "</dd>" +
      "<dt>Model</dt><dd>" + esc(d.model_name) + " <span class=\"text-muted\">v" + esc(d.model_version) + "</span></dd>" +
      "</dl>" +
      '<div class="small text-muted text-uppercase mb-1">Top contributing features</div><div class="mb-3">' + expl + "</div>" +
      '<div class="small text-muted text-uppercase mb-2">Risk factors</div>' + factors +
      (ra && ra.rationale ? '<p class="small text-muted mt-2 mb-0">' + esc(ra.rationale) + "</p>" : "");
  }

  function renderEvidence(inc) {
    const inv = inc.investigation;
    if (!inv) return empty("No investigation was produced for this detection.");
    const tl = inv.timeline.length ? '<ul class="tl">' + inv.timeline.map((t) =>
      '<li><div class="t">' + fmtTime(t.timestamp, true) + " &middot; " + esc(t.event_id) + "</div><div>" + esc(t.description) + "</div></li>").join("") + "</ul>" : empty("No timeline entries");
    const iocs = inv.iocs.length ? inv.iocs.map((i) => '<span class="chip" title="' + esc(i.context) + '"><span class="k">' + esc(i.ioc_type) + "</span>" + esc(i.value) + "</span>").join("") : '<span class="text-muted">None</span>';
    const mitre = inv.tactics.length || inv.techniques.length ?
      inv.tactics.map((t) => '<span class="chip">' + esc(t) + "</span>").join("") + inv.techniques.map((t) => '<span class="chip"><span class="k">MITRE</span>' + esc(t) + "</span>").join("") : '<span class="text-muted">No mapping</span>';
    return '<p>' + esc(inv.summary) + "</p>" +
      '<div class="small text-muted text-uppercase mb-1">Findings</div><ul class="ps-3">' + (inv.findings.map((f) => "<li>" + esc(f) + "</li>").join("") || "<li class=\"text-muted\">None</li>") + "</ul>" +
      '<div class="small text-muted text-uppercase mb-1">Indicators of compromise</div><div class="mb-3">' + iocs + "</div>" +
      '<div class="small text-muted text-uppercase mb-1">ATT&amp;CK</div><div class="mb-3">' + mitre + "</div>" +
      '<div class="small text-muted text-uppercase mb-2">Timeline (' + inv.timeline.length + " events, " + inv.related_event_ids.length + " related)</div>" + tl;
  }

  function renderResponse(inc) {
    if (!inc.actions.length) return empty("No response actions recommended.");
    return inc.actions.map((a) => '<div class="sn-card mb-2"><div class="sn-card-b">' +
      '<div class="d-flex justify-content-between align-items-start"><strong>' + esc(pretty(a.action_type)) + '</strong><span class="sev sev-' + (a.priority <= 1 ? "critical" : a.priority === 2 ? "high" : a.priority === 3 ? "medium" : "low") + '">P' + esc(a.priority) + "</span></div>" +
      '<div class="mono my-1">' + (a.target ? esc(a.target) : "(no target)") + "</div>" +
      '<div class="small text-muted">' + esc(a.rationale) + '</div><div class="small mt-2">Status: <strong>' + esc(a.status) + "</strong> &middot; " + (a.automated ? "automated" : "recommendation only") + "</div></div></div>").join("");
  }

  // ------------------------------------------------------------------ incident drawer (Offcanvas)
  function openIncident(inc) {
    const host = $("#incidentDrawer"); if (!host || !inc) return;
    $("#drawerTitle").textContent = pretty(inc.attackType) + " - " + inc.id;
    $("#drawerSev").innerHTML = sevBadge(inc.severity) + " " + statusBadge(inc.status);
    $("#tab-overview").innerHTML = renderOverview(inc);
    $("#tab-evidence").innerHTML = renderEvidence(inc);
    $("#tab-response").innerHTML = renderResponse(inc);
    setupTriage(inc);
    if (window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance(host).show();
  }

  // Analyst triage (live data only). It records a decision in the database; no action is executed.
  function setupTriage(inc) {
    const box = $("#drawerTriage"); if (!box) return;
    const live = S.source === "live" && S.vm;
    box.classList.toggle("d-none", !live);
    if (!live) return;
    box.querySelectorAll("button[data-triage]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await fetch(CFG.apiBase + "/incidents/" + encodeURIComponent(inc.incidentId) + "/status", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ run_id: S.vm.runId, status: btn.dataset.triage })
          });
          if (!res.ok) throw new Error("HTTP " + res.status);
          inc.status = btn.dataset.triage;
          $("#drawerSev").innerHTML = sevBadge(inc.severity) + " " + statusBadge(inc.status);
          $("#tab-overview").innerHTML = renderOverview(inc);
          if (S.reload) await S.reload();
        } catch (e) { window.alert("Could not update the incident: " + e.message); }
      };
    });
  }

  // ------------------------------------------------------------------ generic table with sorting
  /* cols: [{label, html(row)->safe html, sort(row)->value, cls}] */
  function table(host, cols, rows, opts) {
    opts = opts || {};
    const st = table._state.get(host) || { col: opts.sortCol != null ? opts.sortCol : null, dir: opts.sortDir || -1 };
    table._state.set(host, st);
    let data = rows.slice();
    if (st.col != null && cols[st.col] && cols[st.col].sort) {
      const f = cols[st.col].sort;
      data.sort((a, b) => { const x = f(a), y = f(b); return (x < y ? -1 : x > y ? 1 : 0) * st.dir; });
    }
    if (!data.length) { host.innerHTML = empty(opts.empty || "Nothing to show."); return; }
    host.innerHTML = '<table class="table table-hover sn-table"><thead><tr>' +
      cols.map((c, i) => "<th" + (c.sort ? ' role="button" data-sort="' + i + '"' : "") + ">" + esc(c.label) + (st.col === i ? (st.dir < 0 ? " &#9662;" : " &#9652;") : "") + "</th>").join("") +
      "</tr></thead><tbody>" + data.map((r, ri) => '<tr class="' + (opts.onRow ? "clickable " : "") + (opts.selectedId && opts.rowId && opts.rowId(r) === opts.selectedId ? "selected" : "") + '" data-i="' + ri + '">' +
        cols.map((c) => "<td" + (c.cls ? ' class="' + c.cls + '"' : "") + ">" + c.html(r) + "</td>").join("") + "</tr>").join("") + "</tbody></table>";
    host.querySelectorAll("th[data-sort]").forEach((th) => th.addEventListener("click", () => {
      const i = Number(th.dataset.sort); st.dir = st.col === i ? -st.dir : -1; st.col = i; table(host, cols, rows, opts);
    }));
    if (opts.onRow) host.querySelectorAll("tbody tr").forEach((tr) => tr.addEventListener("click", () => opts.onRow(data[Number(tr.dataset.i)])));
  }
  table._state = new WeakMap();

  // ------------------------------------------------------------------ page bootstrap (load, refresh, source pill)
  function setSource(res) {
    const pill = $("#srcPill"), banner = $("#mockBanner"), err = $("#loadError");
    if (pill) {
      pill.className = "src-pill " + (res.source === "live" ? "src-live" : res.source === "mock" ? "src-mock" : "src-wait");
      pill.textContent = res.source === "live" ? "LIVE API" : res.source === "mock" ? "MOCK DATA" : "NO DATA";
    }
    if (banner) {
      banner.classList.toggle("d-none", res.source !== "mock");
      if (res.source === "mock") {
        banner.textContent = "Showing MOCK data - not real incidents. " + (res.error ? "API unavailable: " + res.error : "Mock mode was requested.");
      }
    }
    if (err) {
      err.classList.toggle("d-none", res.source !== "error");
      if (res.source === "error") err.textContent = "Could not load data from the API: " + res.error;
    }
  }

  /** Every page calls start(render). render(vm) is called after each successful load. */
  function start(render) {
    let busy = false, last = null;
    async function tick() {
      if (busy) return; busy = true;
      try {
        const res = await S.api.load(); setSource(res); S.source = res.source;
        if (res.state) {
          const vm = S.model.build(res.state); S.vm = vm; last = vm;
          const rid = $("#runId"); if (rid) rid.textContent = vm.runId + " (" + vm.stage + ")";
          const lu = $("#lastUpdated"); if (lu) lu.textContent = "Updated " + new Date().toLocaleTimeString([], { hour12: false });
          render(vm);
        }
      } catch (e) {
        console.error(e); const err = $("#loadError");
        if (err) { err.classList.remove("d-none"); err.textContent = "Dashboard error: " + e.message; }
      } finally { busy = false; }
    }
    const btn = $("#refreshBtn"); if (btn) btn.addEventListener("click", tick);
    S.reload = tick;
    const pick = $("#runPick");
    if (pick) fetch(CFG.apiBase + "/runs?limit=20").then((r) => r.json()).then((body) => {
      const current = new URLSearchParams(location.search).get("run");
      pick.replaceChildren(...body.data.map((r, i) => new Option("Run " + r.run_id.slice(-8) + " \u00b7 " + new Date(r.created_at).toLocaleString(), r.run_id, false, current ? r.run_id === current : i === 0)));
      pick.onchange = () => { location.search = "?run=" + encodeURIComponent(pick.value); };
    }).catch(() => {});
    tick();
    if (CFG.refreshSeconds > 0) setInterval(tick, CFG.refreshSeconds * 1000);
    return { reload: tick, last: () => last };
  }

  S.ui = {
    esc: esc, $: $, pretty: pretty, fmtTime: fmtTime, fmtBytes: fmtBytes, pct: pct, sevBadge: sevBadge, statusBadge: statusBadge,
    chips: chips, empty: empty, table: table, openIncident: openIncident, start: start,
    renderOverview: renderOverview, renderEvidence: renderEvidence, renderResponse: renderResponse,
    ATTACK_COLORS: ATTACK_COLORS, SEV_COLORS: SEV_COLORS, STATUS_COLORS: STATUS_COLORS, STATUS_LABEL: STATUS_LABEL
  };
})();
