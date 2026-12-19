/* Investigation Center page. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui;
  let vmRef = null, selected = null;

  function showDetail(inc) {
    selected = inc.id;
    U.$("#invEmpty").classList.add("d-none"); U.$("#invBody").classList.remove("d-none");
    U.$("#invTitle").textContent = U.pretty(inc.attackType) + " - " + inc.id;
    U.$("#invSev").innerHTML = U.sevBadge(inc.severity) + " " + U.statusBadge(inc.status);
    U.$("#invEvidence").innerHTML = U.renderEvidence(inc);
    U.$("#invOverview").innerHTML = U.renderOverview(inc);
    const box = U.$("#invEvents");
    U.table(box, [
      { label: "Time", html: (e) => '<span class="mono">' + U.fmtTime(e.timestamp) + "</span>", sort: (e) => e.timestamp },
      { label: "Type", html: (e) => U.esc(e.event_type) },
      { label: "Source", html: (e) => '<span class="mono">' + U.esc(e.src_ip || "-") + "</span>" },
      { label: "Destination", html: (e) => '<span class="mono">' + U.esc(e.dst_ip || "-") + (e.dst_port != null ? ":" + U.esc(e.dst_port) : "") + "</span>" },
      { label: "User", html: (e) => U.esc(e.user || "-") },
      { label: "Seed", html: (e) => (inc.detection.event_ids.includes(e.event_id) ? '<span class="sev sev-info">detected</span>' : '<span class="text-muted">context</span>') }
    ], inc.events, { empty: "No related events.", sortCol: 0, sortDir: 1 });
    drawList();
  }

  function drawList() {
    if (!vmRef) return;
    const q = U.$("#invSearch").value.trim().toLowerCase();
    const rows = vmRef.incidents.filter((i) => i.investigation &&
      (!q || [i.id, i.srcIp, i.host, i.user, i.investigation.summary].some((v) => v != null && String(v).toLowerCase().includes(q))));
    U.$("#invCount").textContent = "(" + rows.length + ")";
    U.table(U.$("#tblInv"), [
      { label: "Incident", html: (i) => "<div>" + U.esc(U.pretty(i.attackType)) + '</div><div class="mono text-muted">' + U.esc(i.id) + "</div>", sort: (i) => i.attackType },
      { label: "Hosts", html: (i) => U.esc((i.investigation.affected_hosts || []).join(", ") || "-") },
      { label: "Evidence", html: (i) => '<span class="mono">' + U.esc(i.investigation.related_event_ids.length) + " ev / " + U.esc(i.investigation.iocs.length) + " IOC</span>", sort: (i) => i.investigation.related_event_ids.length },
      { label: "Severity", html: (i) => U.sevBadge(i.severity), sort: (i) => S.SEV_ORDER.length - S.SEV_ORDER.indexOf(i.severity) }
    ], rows, { onRow: showDetail, selectedId: selected, rowId: (i) => i.id, empty: "No investigations.", sortCol: 3 });
  }

  function render(vm) {
    vmRef = vm;
    drawList();
    const cur = selected && vm.incidentById.get(selected);
    if (cur) showDetail(cur);                              // keep the open detail fresh after auto-refresh
  }

  U.$("#invSearch").addEventListener("input", drawList);
  S.ui.start(render);
})();
