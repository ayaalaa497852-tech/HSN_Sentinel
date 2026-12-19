/* Network Monitoring page. */
(function () {
  "use strict";
  const S = window.Sentinel, U = S.ui, C = S.charts;
  let vmRef = null;

  function drawFlows() {
    if (!vmRef) return;
    const q = U.$("#flowSearch").value.trim().toLowerCase();
    const only = U.$("#onlyFlagged").checked;
    let rows = vmRef.events.slice().sort((a, b) => (a.timestamp < b.timestamp ? 1 : -1));
    if (only) rows = rows.filter((e) => vmRef.attackedEventIds.has(e.event_id));
    if (q) rows = rows.filter((e) => [e.src_ip, e.dst_ip, e.host, e.user, e.dst_port, e.protocol, e.event_type].some((v) => v != null && String(v).toLowerCase().includes(q)));
    const total = rows.length; rows = rows.slice(0, 200);          // keep the DOM small
    U.table(U.$("#tblFlows"), [
      { label: "Time", html: (e) => '<span class="mono">' + U.fmtTime(e.timestamp) + "</span>", sort: (e) => e.timestamp },
      { label: "Source", html: (e) => '<span class="mono">' + U.esc(e.src_ip || "-") + "</span>", sort: (e) => e.src_ip || "" },
      { label: "Destination", html: (e) => '<span class="mono">' + U.esc(e.dst_ip || "-") + (e.dst_port != null ? ":" + U.esc(e.dst_port) : "") + "</span>", sort: (e) => e.dst_ip || "" },
      { label: "Proto", html: (e) => U.esc((e.protocol || "-").toUpperCase()), sort: (e) => e.protocol || "" },
      { label: "In", html: (e) => U.fmtBytes(e.bytes_in), sort: (e) => e.bytes_in },
      { label: "Out", html: (e) => U.fmtBytes(e.bytes_out), sort: (e) => e.bytes_out },
      { label: "Duration", html: (e) => U.esc(Number(e.duration).toFixed(2)) + " s", sort: (e) => e.duration },
      { label: "Type", html: (e) => U.esc(e.event_type) },
      { label: "Flag", html: (e) => (vmRef.attackedEventIds.has(e.event_id) ? '<span class="sev sev-critical">flagged</span>' : '<span class="text-muted">-</span>') }
    ], rows, { empty: "No flows match.", sortCol: 0 });
    if (total > rows.length) U.$("#tblFlows").insertAdjacentHTML("beforeend", '<div class="small text-muted p-2">Showing the latest ' + rows.length + " of " + total + " flows.</div>");
  }

  function render(vm) {
    vmRef = vm;
    const bytesIn = vm.events.reduce((s, e) => s + (e.bytes_in || 0), 0), bytesOut = vm.events.reduce((s, e) => s + (e.bytes_out || 0), 0);
    U.$("#nEvents").textContent = vm.events.length.toLocaleString();
    U.$("#nBytes").textContent = U.fmtBytes(bytesIn + bytesOut);
    U.$("#nBytesHint").textContent = "in " + U.fmtBytes(bytesIn) + " / out " + U.fmtBytes(bytesOut);
    U.$("#nFlagged").textContent = vm.attackedEventIds.size;
    U.$("#nSources").textContent = new Set(vm.events.map((e) => e.src_ip).filter(Boolean)).size;

    const series = S.model.networkSeries(vm, 5);
    C.activity("chRate", series); C.traffic("chBytes", series);

    const proto = S.model.topBy(vm, (e) => (e.protocol || "other").toUpperCase(), () => 1, 6);
    C.donut("chProto", Object.fromEntries(proto.map((p) => [p.key, p.value])), { TCP: "#ff2d46", UDP: "#b3122b", ICMP: "#f7d154" }, (k) => k);
    const ports = S.model.topBy(vm, (e) => e.dst_port, () => 1, 8);
    C.bars("chPorts", ports.map((p) => ({ label: String(p.key), value: p.value, color: p.flagged ? "#ff4d6d" : "#ff2d46" })), { empty: "No port data." });

    const talkers = S.model.topBy(vm, (e) => e.src_ip, (e) => (e.bytes_in || 0) + (e.bytes_out || 0), 8);
    U.table(U.$("#tblTalkers"), [
      { label: "Source", html: (t) => '<span class="mono">' + U.esc(t.key) + "</span>" },
      { label: "Traffic", html: (t) => U.fmtBytes(t.value), sort: (t) => t.value },
      { label: "Events", html: (t) => U.esc(t.events), sort: (t) => t.events },
      { label: "Flagged", html: (t) => (t.flagged ? '<span class="sev sev-critical">' + U.esc(t.flagged) + "</span>" : '<span class="text-muted">0</span>'), sort: (t) => t.flagged }
    ], talkers, { empty: "No sources.", sortCol: 1 });
    drawFlows();
  }

  U.$("#flowSearch").addEventListener("input", drawFlows);
  U.$("#onlyFlagged").addEventListener("change", drawFlows);
  S.ui.start(render);
})();
