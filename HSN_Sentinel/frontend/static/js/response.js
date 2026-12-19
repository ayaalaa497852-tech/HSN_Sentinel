/* Response Center page. Read-only: shows the Response agent's recommendations. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui, C = S.charts;
  let rowsAll = [];
  const ACTION_COLORS = { block_ip: "#ff4d6d", isolate_host: "#ff9f43", disable_account: "#ff8a97", reset_credentials: "#b3122b", monitor: "#9a8d95", escalate: "#f7d154", no_action: "#94a3b8" };
  const ACT_STATUS_COLORS = { proposed: "#f7d154", approved: "#9a8d95", executed: "#4ade80", rejected: "#7f8ca6" };

  function fillSelect(sel, values, labelFn) {
    const cur = sel.value; const first = sel.options[0]; sel.innerHTML = ""; sel.appendChild(first);
    values.forEach((v) => { const o = document.createElement("option"); o.value = v; o.textContent = labelFn(v); sel.appendChild(o); });
    sel.value = values.includes(cur) ? cur : "";
  }
  const count = (rows, f) => rows.reduce((m, r) => { const k = f(r); m[k] = (m[k] || 0) + 1; return m; }, {});

  function drawTable() {
    const t = U.$("#rcType").value, s = U.$("#rcStatus").value;
    const rows = rowsAll.filter((r) => (!t || r.action.action_type === t) && (!s || r.action.status === s));
    U.$("#rcCount").textContent = "(" + rows.length + " of " + rowsAll.length + ")";
    U.table(U.$("#tblActions"), [
      { label: "Priority", html: (r) => '<span class="sev sev-' + (r.action.priority <= 1 ? "critical" : r.action.priority === 2 ? "high" : r.action.priority === 3 ? "medium" : "low") + '">P' + U.esc(r.action.priority) + "</span>", sort: (r) => -r.action.priority },
      { label: "Action", html: (r) => '<span style="color:' + (ACTION_COLORS[r.action.action_type] || "#94a3b8") + '">&#9679;</span> ' + U.esc(U.pretty(r.action.action_type)), sort: (r) => r.action.action_type },
      { label: "Target", html: (r) => '<span class="mono">' + U.esc(r.action.target || "(none)") + "</span>", sort: (r) => r.action.target || "" },
      { label: "Incident", html: (r) => U.esc(U.pretty(r.inc.attackType)) + ' <span class="mono text-muted">' + U.esc(r.inc.id) + "</span>", sort: (r) => r.inc.attackType },
      { label: "Severity", html: (r) => U.sevBadge(r.inc.severity), sort: (r) => S.SEV_ORDER.length - S.SEV_ORDER.indexOf(r.inc.severity) },
      { label: "Status", html: (r) => '<span class="st" style="--c:' + (ACT_STATUS_COLORS[r.action.status] || "#7f8ca6") + '">' + U.esc(r.action.status) + "</span>", sort: (r) => r.action.status },
      { label: "Rationale", html: (r) => '<span class="small text-muted">' + U.esc(r.action.rationale) + "</span>" }
    ], rows, { onRow: (r) => U.openIncident(r.inc), empty: "No recommendations match the filters.", sortCol: 0 });
  }

  function render(vm) {
    rowsAll = [];
    vm.incidents.forEach((inc) => inc.actions.forEach((a) => rowsAll.push({ inc: inc, action: a })));
    U.$("#rcTotal").textContent = rowsAll.length;
    U.$("#rcUrgent").textContent = rowsAll.filter((r) => r.action.priority === 1).length;
    U.$("#rcPending").textContent = rowsAll.filter((r) => r.action.status === "proposed").length;
    U.$("#rcDone").textContent = rowsAll.filter((r) => r.action.status === "executed").length;
    C.donut("chActType", count(rowsAll, (r) => r.action.action_type), ACTION_COLORS, U.pretty);
    C.donut("chActStatus", count(rowsAll, (r) => r.action.status), ACT_STATUS_COLORS, U.pretty);
    fillSelect(U.$("#rcType"), Object.keys(count(rowsAll, (r) => r.action.action_type)).sort(), U.pretty);
    fillSelect(U.$("#rcStatus"), Object.keys(count(rowsAll, (r) => r.action.status)).sort(), U.pretty);
    drawTable();
  }

  ["#rcType", "#rcStatus"].forEach((id) => U.$(id).addEventListener("change", drawTable));
  S.ui.start(render);
})();
