/* Security Reports page: shows the Response agent's Report plus run log; client-side exports of data already loaded. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui, C = S.charts;
  let vmRef = null;

  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type: type }));
    const a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  // Neutralise spreadsheet formula injection: log data is attacker-influenced.
  const csvCell = (v) => { let s = v == null ? "" : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };

  function incidentsCsv(vm) {
    const head = ["incident_id", "attack_type", "severity", "risk_score", "rank", "confidence", "status", "src_ip", "dst_ip", "host", "user", "first_seen"];
    const rows = vm.incidents.map((i) => [i.incidentId, i.attackType, i.severity, i.riskScore, i.rank, i.confidence, i.status, i.srcIp, i.dstIp, i.host, i.user, i.firstSeen]);
    return [head].concat(rows).map((r) => r.map(csvCell).join(",")).join("\r\n");
  }

  function render(vm) {
    vmRef = vm;
    const rep = vm.report;
    U.$("#repTitle").textContent = rep ? (rep.title || U.pretty(rep.report_type || "security report")) : "No report generated for this run";
    U.$("#repSummary").textContent = rep ? rep.summary : "No report has been stored for this run yet.";
    U.$("#repMeta").textContent = rep ? [rep.report_id && "Report " + rep.report_id, rep.generated_at && "generated " + U.fmtTime(rep.generated_at, true), rep.run_id && "run " + rep.run_id].filter(Boolean).join(" - ") : "";
    const t = (rep && rep.totals) || {};
    U.$("#rEvents").textContent = t.events != null ? t.events : vm.events.length;
    U.$("#rDet").textContent = t.detections != null ? t.detections : vm.incidents.length;
    U.$("#rInv").textContent = t.investigations != null ? t.investigations : vm.state.investigations.length;
    U.$("#rResp").textContent = t.responses != null ? t.responses : vm.state.responses.length;

    const sc = (rep && rep.severity_counts) || vm.bySeverity;
    C.bars("chRepSev", S.SEV_ORDER.filter((s) => sc[s]).map((s) => ({ label: s, value: sc[s], color: U.SEV_COLORS[s] })), { empty: "No severity data." });

    const f = (rep && rep.top_findings) || [];
    U.$("#repFindings").innerHTML = f.length ? '<ol class="ps-3 mb-0">' + f.map((x) => "<li class=\"mb-2\">" + U.esc(x) + "</li>").join("") + "</ol>" : U.empty("No findings reported.");

    U.table(U.$("#tblRunLog"), [
      { label: "Agent", html: (r) => U.esc(U.pretty(r.agent)) },
      { label: "Status", html: (r) => '<span class="sev sev-' + (r.status === "success" ? "low" : r.status === "failed" ? "critical" : "medium") + '">' + U.esc(r.status) + "</span>" },
      { label: "In", html: (r) => U.esc(r.items_in) }, { label: "Out", html: (r) => U.esc(r.items_out) },
      { label: "Duration", html: (r) => '<span class="mono">' + U.esc(Math.round(r.duration_ms)) + " ms</span>" }
    ], vm.runLog, { empty: "No run log." });

    const paths = (rep && rep.output_paths) || {};
    const files = Object.keys(paths).length ? '<dl class="kv mb-3">' + Object.keys(paths).map((k) => "<dt>" + U.esc(k) + '</dt><dd class="mono">' + U.esc(paths[k]) + "</dd>").join("") + "</dl>" : '<div class="text-muted mb-3">No report files listed.</div>';
    const errs = vm.errors.length ? '<div class="small text-muted text-uppercase mb-1">Errors (' + vm.errors.length + ")</div>" + vm.errors.map((e) =>
      '<div class="small border-top py-1"><span class="sev sev-' + (e.recoverable ? "medium" : "critical") + '">' + U.esc(e.code) + "</span> " + U.esc(e.agent) + ": " + U.esc(e.message) + "</div>").join("") : '<div class="text-muted small">No errors recorded in this run.</div>';
    U.$("#repFiles").innerHTML = files + errs;
  }

  U.$("#btnJson").addEventListener("click", () => vmRef && download((vmRef.runId || "run") + ".json", JSON.stringify(vmRef.state, null, 2), "application/json"));
  U.$("#btnCsv").addEventListener("click", () => vmRef && download((vmRef.runId || "run") + "-incidents.csv", incidentsCsv(vmRef), "text/csv"));
  U.$("#btnPrint").addEventListener("click", () => window.print());
  S.ui.start(render);
})();
