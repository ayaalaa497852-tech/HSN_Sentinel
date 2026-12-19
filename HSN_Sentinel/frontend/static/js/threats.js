/* Threat Detection page. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui, C = S.charts;
  let vmRef = null;

  function fillSelect(sel, values, labelFn) {
    const cur = sel.value; const first = sel.options[0];
    sel.innerHTML = ""; sel.appendChild(first);
    values.forEach((v) => { const o = document.createElement("option"); o.value = v; o.textContent = labelFn(v); sel.appendChild(o); });
    sel.value = values.includes(cur) ? cur : "";
  }

  function drawTable() {
    if (!vmRef) return;
    const q = U.$("#thSearch").value.trim().toLowerCase(), type = U.$("#thType").value, sev = U.$("#thSev").value;
    const rows = vmRef.incidents.filter((i) =>
      (!type || i.attackType === type) && (!sev || i.severity === sev) &&
      (!q || [i.id, i.srcIp, i.dstIp, i.host, i.user].some((v) => v != null && String(v).toLowerCase().includes(q))));
    U.$("#thCount").textContent = "(" + rows.length + " of " + vmRef.incidents.length + ")";
    U.table(U.$("#tblThreats"), [
      { label: "Detected", html: (i) => '<span class="mono">' + U.fmtTime(i.detectedAt, true) + "</span>", sort: (i) => i.detectedAt },
      { label: "Type", html: (i) => '<span style="color:' + (U.ATTACK_COLORS[i.attackType] || "#94a3b8") + '">&#9679;</span> ' + U.esc(U.pretty(i.attackType)), sort: (i) => i.attackType },
      { label: "Source", html: (i) => '<span class="mono">' + U.esc(i.srcIp || "-") + "</span>", sort: (i) => i.srcIp || "" },
      { label: "Target", html: (i) => U.esc(i.host || i.dstIp || "-") + (i.dstPort != null ? ' <span class="mono text-muted">:' + U.esc(i.dstPort) + "</span>" : "") },
      { label: "Confidence", html: (i) => '<div class="d-flex align-items-center gap-2"><div class="bar flex-grow-1" style="min-width:60px"><span style="width:' + Math.round(i.confidence * 100) + '%"></span></div><span class="mono">' + U.pct(i.confidence) + "</span></div>", sort: (i) => i.confidence },
      { label: "Risk", html: (i) => '<span class="score">' + (i.riskScore != null ? U.esc(i.riskScore) : "-") + "</span>", sort: (i) => (i.riskScore == null ? -1 : i.riskScore) },
      { label: "Severity", html: (i) => U.sevBadge(i.severity), sort: (i) => S.SEV_ORDER.length - S.SEV_ORDER.indexOf(i.severity) },
      { label: "Status", html: (i) => U.statusBadge(i.status), sort: (i) => i.status }
    ], rows, { onRow: U.openIncident, empty: "No detections match the filters.", sortCol: 5 });
  }

  function render(vm) {
    vmRef = vm;
    C.donut("chType", vm.byAttack, U.ATTACK_COLORS, U.pretty);
    C.bars("chSev", S.SEV_ORDER.filter((s) => vm.bySeverity[s]).map((s) => ({ label: s, value: vm.bySeverity[s], color: U.SEV_COLORS[s] })), { empty: "No incidents." });
    C.scatterRisk("chScatter", vm.incidents);
    fillSelect(U.$("#thType"), Object.keys(vm.byAttack).sort(), U.pretty);
    fillSelect(U.$("#thSev"), S.SEV_ORDER.filter((s) => vm.bySeverity[s]), (s) => s);
    drawTable();
  }

  ["#thSearch", "#thType", "#thSev"].forEach((id) => U.$(id).addEventListener(id === "#thSearch" ? "input" : "change", drawTable));
  S.ui.start(render);
})();
