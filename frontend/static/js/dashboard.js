/* Main Dashboard page. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui, C = S.charts;

  function render(vm) {
    const k = vm.kpi;
    U.$("#kpiIncidents").textContent = k.incidents;
    U.$("#kpiIncidentsHint").textContent = k.actions + " response actions recommended";
    U.$("#kpiCritical").textContent = k.critical;
    U.$("#kpiOpen").textContent = k.open;
    U.$("#kpiOpenHint").textContent = k.pendingActions + " actions awaiting approval";
    U.$("#kpiEvents").textContent = k.events.toLocaleString();

    // Calculate flagged rate using distinct detection event IDs.
    U.$("#kpiEventsHint").textContent =
      (k.events ? ((k.flaggedEvents / k.events) * 100).toFixed(1) : "0") + "% of events flagged";

    U.$("#kpiResolved").textContent = vm.incidents.filter((i) => i.status === "resolved").length;
    renderCampaigns(vm);

    C.donut("chThreats", vm.byAttack, U.ATTACK_COLORS, U.pretty);
    C.donut("chStatus", vm.byStatus, U.STATUS_COLORS, (s) => U.STATUS_LABEL[s] || s);
    C.bars("chSeverity", S.SEV_ORDER.filter((s) => vm.bySeverity[s]).map((s) => ({ label: s, value: vm.bySeverity[s], color: U.SEV_COLORS[s] })), { empty: "No incidents." });
    C.activity("chActivity", S.model.networkSeries(vm, 5));

    // recent security events = latest incidents by time
    const recent = vm.incidents.slice().sort((a, b) => (a.firstSeen < b.firstSeen ? 1 : -1)).slice(0, 12);
    U.table(U.$("#tblRecent"), [
      { label: "Time", html: (r) => '<span class="mono">' + U.fmtTime(r.firstSeen) + "</span>", sort: (r) => r.firstSeen },
      { label: "Type", html: (r) => U.esc(U.pretty(r.attackType)), sort: (r) => r.attackType },
      { label: "Source", html: (r) => '<span class="mono">' + U.esc(r.srcIp || "-") + "</span>" },
      { label: "Target", html: (r) => U.esc(r.host || r.dstIp || "-") },
      { label: "Severity", html: (r) => U.sevBadge(r.severity), sort: (r) => S.SEV_ORDER.length - S.SEV_ORDER.indexOf(r.severity) },
      { label: "Status", html: (r) => U.statusBadge(r.status) }
    ], recent, { onRow: U.openIncident, empty: "No security events in this run.", sortCol: 0 });

    const top = vm.incidents[0];
    const host = U.$("#topIncident");
    if (!top) { host.innerHTML = U.empty("No incidents."); return; }
    host.innerHTML = '<div class="d-flex justify-content-between align-items-center mb-2"><strong>' + U.esc(U.pretty(top.attackType)) + "</strong>" + U.sevBadge(top.severity) + "</div>" +
      '<p class="small text-muted mb-3">' + U.esc(top.investigation ? top.investigation.summary : "No investigation summary.") + "</p>" +
      '<div class="small text-muted text-uppercase mb-1">Evidence</div><ul class="ps-3 small">' +
      ((top.investigation && top.investigation.findings.slice(0, 3).map((f) => "<li>" + U.esc(f) + "</li>").join("")) || '<li class="text-muted">None</li>') + "</ul>" +
      '<div class="small text-muted text-uppercase mb-1">Recommended response</div>' +
      (top.actions.slice(0, 3).map((a) => '<div class="d-flex justify-content-between small py-1 border-top"><span>' + U.esc(U.pretty(a.action_type)) + ' <span class="mono text-muted">' + U.esc(a.target) + "</span></span><span>P" + U.esc(a.priority) + "</span></div>").join("") || '<div class="text-muted small">None</div>') +
      '<button class="btn btn-sm btn-sn mt-3" id="btnTop" type="button">Open full details</button>';
    U.$("#btnTop").addEventListener("click", () => U.openIncident(top));
  }

  async function renderCampaigns(vm) {
    const host = U.$("#tblCampaigns");
    if (S.source !== "live") { host.innerHTML = U.empty("Available with live data."); return; }
    try {
      const res = await fetch("/api/campaigns?run_id=" + encodeURIComponent(vm.runId));
      if (!res.ok) throw new Error("HTTP " + res.status);
      U.table(host, [
        { label: "Type", html: (r) => U.esc(U.pretty(r.attack_type)), sort: (r) => r.attack_type },
        { label: "Source / target", html: (r) => '<span class="mono">' + U.esc(r.entity) + "</span>" },
        { label: "Incidents", html: (r) => U.esc(r.incidents), sort: (r) => r.incidents },
        { label: "Max risk", html: (r) => U.esc(r.max_risk_score), sort: (r) => r.max_risk_score },
        { label: "Severity", html: (r) => U.sevBadge(r.severity) },
        { label: "First seen", html: (r) => U.fmtTime(r.first_seen, true), sort: (r) => r.first_seen }
      ], (await res.json()).data, { empty: "No campaigns.", sortCol: 3 });
    } catch (e) { host.innerHTML = U.empty("Could not load campaigns: " + e.message); }
  }

  S.ui.start(render);
})();