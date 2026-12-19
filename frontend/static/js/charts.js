/* Sentinel AI dashboard - Plotly helpers with the shared dark theme. Presentation only. */
(function () {
  "use strict";
  const S = (window.Sentinel = window.Sentinel || {});
  const U = () => S.ui;

  const BASE = {
    paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)",
    font: { color: "#a1959c", family: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif", size: 12 },
    margin: { l: 44, r: 16, t: 10, b: 36 }, showlegend: false,
    xaxis: { gridcolor: "#2a2027", zerolinecolor: "#2a2027", linecolor: "#2a2027" },
    yaxis: { gridcolor: "#2a2027", zerolinecolor: "#2a2027", linecolor: "#2a2027" },
    hoverlabel: { bgcolor: "#151116", bordercolor: "#2a2027", font: { color: "#f5f1f3" } }
  };
  const CONFIG = { responsive: true, displaylogo: false, displayModeBar: false };

  function merge(a, b) {
    const o = Object.assign({}, a);
    Object.keys(b || {}).forEach((k) => { o[k] = b[k] && typeof b[k] === "object" && !Array.isArray(b[k]) && a[k] && typeof a[k] === "object" ? merge(a[k], b[k]) : b[k]; });
    return o;
  }

  function draw(id, traces, layout, emptyMsg) {
    const el = document.getElementById(id); if (!el) return;
    if (!window.Plotly) { el.innerHTML = U().empty("Plotly could not be loaded (check the CDN / network)."); return; }
    const hasData = traces.some((t) => (t.values || t.y || t.x || []).length);
    if (!hasData) { if (el.data) window.Plotly.purge(el); el.innerHTML = U().empty(emptyMsg || "No data yet."); return; }
    if (!el.data) el.innerHTML = "";
    window.Plotly.react(el, traces, merge(BASE, layout), CONFIG);
  }

  // Donut: {label: count}, colors: {label: color}
  function donut(id, counts, colors, labelFn) {
    const keys = Object.keys(counts);
    draw(id, [{
      type: "pie", hole: 0.62, sort: false, labels: keys.map((k) => (labelFn ? labelFn(k) : k)), values: keys.map((k) => counts[k]),
      marker: { colors: keys.map((k) => colors[k] || "#94a3b8"), line: { color: "#121014", width: 2 } },
      textinfo: "value", hovertemplate: "%{label}: %{value} (%{percent})<extra></extra>"
    }], { showlegend: true, legend: { orientation: "v", x: 1, y: 0.5 }, margin: { l: 8, r: 8, t: 8, b: 8 } }, "No incidents.");
  }

  // Horizontal or vertical bar: items [{label, value, color}]
  function bars(id, items, opts) {
    opts = opts || {}; const horiz = !!opts.horizontal;
    const lab = items.map((i) => i.label), val = items.map((i) => i.value);
    draw(id, [{
      type: "bar", orientation: horiz ? "h" : "v", x: horiz ? val : lab, y: horiz ? lab : val,
      marker: { color: items.map((i) => i.color || "#ff2d46") }, hovertemplate: "%{" + (horiz ? "y" : "x") + "}: %{" + (horiz ? "x" : "y") + "}<extra></extra>"
    }], horiz ? { margin: { l: opts.left || 110, r: 16, t: 8, b: 30 }, yaxis: { autorange: "reversed", type: "category" } } : { xaxis: { type: "category" } }, opts.empty);
  }

  // Time series of events + flagged events
  function activity(id, series) {
    draw(id, [
      { type: "scatter", mode: "lines", name: "All events", x: series.x, y: series.total, line: { color: "#ff2d46", width: 2, shape: "spline" }, fill: "tozeroy", fillcolor: "rgba(255,45,70,.16)" },
      { type: "scatter", mode: "lines+markers", name: "Flagged", x: series.x, y: series.flagged, line: { color: "#ffffff", width: 2 }, marker: { size: 5 } }
    ], { showlegend: true, legend: { orientation: "h", y: 1.12, x: 0 }, xaxis: { type: "date", tickformat: "%H:%M", automargin: true }, yaxis: { title: { text: "events" } } }, "No network events.");
  }

  function traffic(id, series) {
    draw(id, [
      { type: "bar", name: "Bytes in", x: series.x, y: series.bytesIn, marker: { color: "#9a8d95" } },
      { type: "bar", name: "Bytes out", x: series.x, y: series.bytesOut, marker: { color: "#ff8a97" } }
    ], { barmode: "group", showlegend: true, legend: { orientation: "h", y: 1.12, x: 0 }, yaxis: { title: { text: "bytes" } } }, "No traffic data.");
  }

  function scatterRisk(id, incidents) {
    const rows = incidents.filter((i) => i.riskScore != null);
    draw(id, [{
      type: "scatter", mode: "markers", x: rows.map((i) => i.confidence * 100), y: rows.map((i) => i.riskScore),
      text: rows.map((i) => U().pretty(i.attackType) + " " + i.id), hovertemplate: "%{text}<br>confidence %{x:.0f}%<br>risk %{y}<extra></extra>",
      marker: { size: 11, color: rows.map((i) => U().SEV_COLORS[i.severity] || "#94a3b8"), line: { color: "#09070a", width: 1 }, opacity: 0.9 }
    }], { xaxis: { title: { text: "detection confidence (%)" }, range: [0, 100] }, yaxis: { title: { text: "risk score" }, range: [0, 100] } }, "No scored incidents.");
  }

  S.charts = { draw: draw, donut: donut, bars: bars, activity: activity, traffic: traffic, scatterRisk: scatterRisk };
})();
