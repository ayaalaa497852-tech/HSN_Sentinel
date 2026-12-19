/*
 * MOCK DATA ONLY - used when the API is unavailable (see config.js dataSource).
 * Generates a SharedState-shaped object so the rest of the UI cannot tell mock from real.
 * Deterministic (seeded) so screenshots and demos are repeatable. Contains NO dashboard logic.
 */
(function () {
  "use strict";

  function rng(seed) {                       // mulberry32
    let a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  const ATTACKS = {
    brute_force:          { tactic: "Credential Access",    tech: "T1110", ports: [22, 21, 3389], proto: "tcp", base: 72, label: "Brute-force attempt",
                            actions: [["block_ip", "ip"], ["reset_credentials", "user"]], find: "Rapid repeated authentication failures from one external IP" },
    port_scan:            { tactic: "Discovery",            tech: "T1046", ports: [80, 443, 445, 8080], proto: "tcp", base: 48, label: "Port scan",
                            actions: [["block_ip", "ip"], ["monitor", "host"]], find: "One source probed many destination ports in a short window" },
    dos:                  { tactic: "Impact",               tech: "T1498", ports: [80, 443], proto: "tcp", base: 84, label: "Denial-of-service traffic",
                            actions: [["block_ip", "ip"], ["escalate", "host"]], find: "Sustained high-volume connections to a single web service" },
    malware:              { tactic: "Command and Control",  tech: "T1071", ports: [8080, 443], proto: "tcp", base: 78, label: "Possible malware activity",
                            actions: [["isolate_host", "host"], ["escalate", "host"]], find: "Periodic beaconing to an external address" },
    data_exfiltration:    { tactic: "Exfiltration",         tech: "T1041", ports: [443, 444], proto: "tcp", base: 88, label: "Possible data exfiltration",
                            actions: [["isolate_host", "host"], ["disable_account", "user"]], find: "Unusually large outbound transfer to an external host" },
    privilege_escalation: { tactic: "Privilege Escalation", tech: "T1068", ports: [445, 444], proto: "tcp", base: 66, label: "Possible privilege escalation",
                            actions: [["disable_account", "user"], ["escalate", "host"]], find: "Internal host accessed a service outside its normal pattern" },
    anomaly:              { tactic: null,                   tech: null,    ports: [80, 443, 53], proto: "udp", base: 30, label: "Anomalous activity",
                            actions: [["monitor", "host"]], find: "Flow deviates from the normal baseline but matches no known class" }
  };
  const ORDER = ["brute_force", "dos", "port_scan", "malware", "data_exfiltration", "privilege_escalation", "anomaly"];
  const COUNTS = { brute_force: 5, dos: 3, port_scan: 3, malware: 2, data_exfiltration: 2, privilege_escalation: 2, anomaly: 3 };
  const HOSTS = ["srv-web-01", "srv-db-01", "srv-auth-01", "wks-fin-07", "wks-hr-03", "srv-file-02"];
  const USERS = ["admin", "svc_backup", "j.smith", "m.ali", "root", "a.hassan"];
  const ATTACKERS = ["203.0.113.50", "198.51.100.23", "192.0.2.77", "203.0.113.9", "198.51.100.200", "192.0.2.14"];
  const INTERNAL = ["10.0.0.5", "10.0.0.12", "10.0.0.20", "10.0.1.8", "10.0.1.31", "10.0.2.4"];
  const SEV_BANDS = [[80, "critical"], [60, "high"], [40, "medium"], [20, "low"], [0, "info"]];
  const sevOf = (s) => SEV_BANDS.find((b) => s >= b[0])[1];
  const hex = (r, n) => Array.from({ length: n }, () => "0123456789abcdef"[Math.floor(r() * 16)]).join("");
  const pick = (r, a) => a[Math.floor(r() * a.length)];
  const iso = (ms) => new Date(ms).toISOString().replace("Z", "+00:00");

  function buildState() {
    const r = rng(2026);
    const now = Date.now();
    const start = now - 3 * 3600 * 1000;
    const events = [], detections = [], investigations = [], assessments = [], responses = [];

    function addEvent(ts, o) {
      const dur = o.duration != null ? o.duration : +(r() * 2).toFixed(3);
      const bin = o.bytes_in != null ? o.bytes_in : Math.floor(r() * 9000);
      const bout = o.bytes_out != null ? o.bytes_out : Math.floor(r() * 4000);
      const ev = {
        event_id: "evt-" + hex(r, 12), timestamp: iso(ts), source: o.source || "cicids2017_sample.csv",
        event_type: o.event_type || "network_flow", src_ip: o.src_ip, dst_ip: o.dst_ip,
        src_port: o.src_port != null ? o.src_port : 1024 + Math.floor(r() * 60000), dst_port: o.dst_port,
        protocol: o.protocol || "tcp", user: o.user || null, host: o.host || null, action: o.action || null,
        status: o.status || null, bytes_in: bin, bytes_out: bout, duration: dur, label: o.label || null,
        features: { duration: dur, bytes_in: bin, bytes_out: bout, dst_port: o.dst_port },
        attributes: {}, raw: null
      };
      events.push(ev);
      return ev;
    }

    // benign background traffic
    for (let i = 0; i < 110; i++) {
      addEvent(start + r() * (now - start), {
        src_ip: pick(r, INTERNAL), dst_ip: pick(r, INTERNAL), dst_port: pick(r, [80, 443, 53, 22, 445]),
        protocol: pick(r, ["tcp", "tcp", "udp"]), host: pick(r, HOSTS), label: "BENIGN"
      });
    }

    let n = 0;
    ORDER.forEach((type) => {
      const spec = ATTACKS[type];
      for (let k = 0; k < COUNTS[type]; k++, n++) {
        const t0 = start + (0.08 + 0.88 * r()) * (now - start);
        const src = pick(r, ATTACKERS), dst = pick(r, INTERNAL), host = pick(r, HOSTS), user = pick(r, USERS);
        const port = pick(r, spec.ports);
        const nEv = type === "brute_force" ? 4 + Math.floor(r() * 3) : 1 + Math.floor(r() * 3);
        const evs = [];
        for (let e = 0; e < nEv; e++) {
          evs.push(addEvent(t0 + e * (type === "brute_force" ? 1500 : 4000), {
            src_ip: src, dst_ip: dst, dst_port: type === "port_scan" ? pick(r, [21, 22, 23, 80, 443, 445, 3389]) : port,
            protocol: spec.proto, host: host, user: type === "brute_force" || type === "privilege_escalation" || type === "data_exfiltration" ? user : null,
            event_type: type === "brute_force" ? "login_failed" : "network_flow",
            action: type === "brute_force" ? "login" : null, status: type === "brute_force" ? "failure" : null,
            source: type === "brute_force" ? "auth.log" : "cicids2017_sample.csv",
            bytes_out: type === "data_exfiltration" ? 3e6 + Math.floor(r() * 4e6) : (type === "dos" ? 800 : undefined),
            bytes_in: type === "dos" ? 11500 : undefined, duration: type === "dos" ? 60 + r() * 50 : undefined,
            label: type
          }));
        }
        const conf = Math.min(0.99, 0.55 + r() * 0.44);
        const score = Math.max(5, Math.min(99.5, +(spec.base + (r() - 0.5) * 22).toFixed(1)));
        const detId = "det-" + hex(r, 12), invId = "inv-" + hex(r, 12), raId = "ra-" + hex(r, 12);
        detections.push({
          detection_id: detId, event_ids: evs.map((x) => x.event_id), attack_type: type, confidence: +conf.toFixed(4),
          anomaly_score: +(0.3 + r() * 0.65).toFixed(4), model_name: "sentinel_rf_balanced", model_version: "0.1.0",
          detected_at: iso(t0 + 20000), explanation: { duration: +(r() * 0.4).toFixed(3), bytes_out: +(r() * 0.3).toFixed(3), bytes_in: +(r() * 0.2).toFixed(3), dst_port: +(r() * 0.2).toFixed(3) }
        });
        const timeline = evs.map((x) => ({ timestamp: x.timestamp, event_id: x.event_id, description: (x.event_type.replace("_", " ")) + "; src_ip=" + x.src_ip + "; dst_ip=" + x.dst_ip + (x.user ? "; user=" + x.user : "") }));
        investigations.push({
          investigation_id: invId, detection_id: detId, summary: spec.label + " from " + src + " against " + host + " (" + evs.length + " related event(s)).",
          related_event_ids: evs.map((x) => x.event_id), timeline: timeline,
          iocs: [{ ioc_type: "ip", value: src, context: "source IP" }, { ioc_type: "ip", value: dst, context: "destination IP" }, { ioc_type: "host", value: host, context: "host observed in event" }].concat(
            evs[0].user ? [{ ioc_type: "user", value: evs[0].user, context: "user observed in event" }] : []),
          affected_hosts: [host], affected_users: evs[0].user ? [evs[0].user] : [],
          tactics: spec.tactic ? [spec.tactic] : [], techniques: spec.tech ? [spec.tech] : [],
          findings: [spec.find, evs.length + " event(s) correlated within the configured window"], confidence: +conf.toFixed(4), created_at: iso(t0 + 40000)
        });
        assessments.push({
          assessment_id: raId, detection_id: detId, investigation_id: invId, risk_score: score, severity: sevOf(score), rank: 0,
          factors: { detection_confidence: +conf.toFixed(2), asset_criticality: +(0.3 + r() * 0.7).toFixed(2), event_volume: +Math.min(1, evs.length / 6).toFixed(2), ioc_reputation: +(r() * 0.9).toFixed(2), recurrence: +(r() * 0.8).toFixed(2) },
          rationale: "Driven mainly by detection confidence and asset criticality.", created_at: iso(t0 + 60000)
        });
        spec.actions.forEach((a, i) => {
          const tgt = a[1] === "ip" ? src : a[1] === "user" ? (evs[0].user || user) : host;
          const roll = r();
          responses.push({
            action_id: "act-" + hex(r, 12), assessment_id: raId, action_type: a[0], target: tgt,
            rationale: "Recommended for " + spec.label.toLowerCase() + " (" + sevOf(score) + " risk).",
            priority: score >= 80 ? 1 : score >= 60 ? 2 : score >= 40 ? 3 : 4, automated: false,
            status: roll < 0.12 ? "executed" : roll < 0.3 ? "approved" : roll < 0.36 ? "rejected" : "proposed", created_at: iso(t0 + 80000 + i)
          });
        });
      }
    });

    assessments.slice().sort((a, b) => b.risk_score - a.risk_score).forEach((a, i) => { a.rank = i + 1; });
    events.sort((a, b) => (a.timestamp < b.timestamp ? -1 : 1));

    const sevCounts = {};
    assessments.forEach((a) => { sevCounts[a.severity] = (sevCounts[a.severity] || 0) + 1; });
    const alerts = detections.map((d) => {
      const a = assessments.find((x) => x.detection_id === d.detection_id);
      return { detection_id: d.detection_id, severity: a.severity };
    });

    return {
      run_id: "run-mock00000001", schema_version: "1.0.0", created_at: iso(start), stage: "responded",
      raw_input: { source_type: "csv", path: "data/samples/cicids2017_sample.csv", records: [], options: {} },
      events: events, detections: detections, investigations: investigations, risk_assessments: assessments, responses: responses,
      report: {
        report_id: "rep-mock0001", run_id: "run-mock00000001", title: "Sentinel AI Incident Report (MOCK)",
        summary: detections.length + " detections from " + events.length + " events (mock data).", generated_at: iso(now),
        totals: { events: events.length, detections: detections.length, investigations: investigations.length, responses: responses.length },
        severity_counts: sevCounts,
        top_findings: assessments.slice().sort((a, b) => a.rank - b.rank).slice(0, 5).map((a) => {
          const d = detections.find((x) => x.detection_id === a.detection_id);
          return ATTACKS[d.attack_type].find + " (risk " + a.risk_score + ")";
        }),
        output_paths: { json: "reports/run-mock00000001/report.json", markdown: "reports/run-mock00000001/report.md" }
      },
      errors: [],
      run_log: ["ingestion", "detection", "investigation", "risk", "response"].map((a, i) => ({ agent: a, status: "success", started_at: iso(now - (5 - i) * 2000), finished_at: iso(now - (4 - i) * 2000), duration_ms: 1800 + i * 90, items_in: i === 0 ? events.length : detections.length, items_out: i === 0 ? events.length : detections.length })),
      metadata: { "detection.alerts": alerts }
    };
  }

  window.SentinelMock = { buildState: buildState };
})();
