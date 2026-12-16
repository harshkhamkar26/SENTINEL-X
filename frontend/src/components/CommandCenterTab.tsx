import { DashboardSnapshot } from "../api";

export type NavTabId =
  | "command"
  | "graph"
  | "incidents"
  | "telemetry"
  | "twin"
  | "predictive"
  | "blockchain";

interface CommandCenterTabProps {
  snapshot: DashboardSnapshot | null;
  onNavigate: (tab: NavTabId) => void;
  onSeedDemo: () => Promise<void>;
  busy: boolean;
}

export function CommandCenterTab({
  snapshot,
  onNavigate,
  onSeedDemo,
  busy,
}: CommandCenterTabProps) {
  const counts = snapshot?.counts;
  const pendingApprovals = (snapshot?.approvals ?? []).filter(
    (a) => a.approval_status === "pending"
  );
  const criticalCases = (snapshot?.cases ?? []).filter((c) =>
    ["high", "critical"].includes(c.severity_label)
  );

  const stages: Array<{
    num: number;
    title: string;
    plain: string;
    metric: string;
    tab: NavTabId;
    cta: string;
  }> = [
    {
      num: 1,
      title: "Telemetry & Quarantine",
      plain:
        "Collects network/Zeek/CSV logs, strips prompt-injection text, and isolates broken payloads.",
      metric: `${counts?.events ?? 0} valid | ${counts?.quarantined ?? 0} quarantined`,
      tab: "telemetry",
      cta: "Open Telemetry & ML",
    },
    {
      num: 2,
      title: "Sigma Rules & ML Scoring",
      plain:
        "Matches known attack patterns (MITRE ATT&CK) and scores anomalies using SHAP explainability.",
      metric: `${counts?.rules ?? 0} rules | ${snapshot?.ml_models.length ?? 0} ML model(s)`,
      tab: "telemetry",
      cta: "Inspect Rules & SHAP",
    },
    {
      num: 3,
      title: "Grounded Knowledge Graph",
      plain:
        "Connects IPs, users, hosts, alerts, and techniques into attack paths backed by real event IDs.",
      metric: `${snapshot?.full_graph.node_count ?? 0} nodes | ${snapshot?.full_graph.edge_count ?? 0} links`,
      tab: "graph",
      cta: "Explore Live Graph",
    },
    {
      num: 4,
      title: "8-Agent AI + Evidence Gate",
      plain:
        "8 specialized AI agents investigate timelines and hypotheses; the Verification Gate blocks fake claims.",
      metric: `${counts?.cases ?? 0} active incident case(s)`,
      tab: "incidents",
      cta: "View Investigations",
    },
    {
      num: 5,
      title: "Digital Twin & Policy Gate",
      plain:
        "Simulates containment impact before execution. AI recommends; deterministic rules & humans approve.",
      metric: `${pendingApprovals.length} pending human approval(s)`,
      tab: "twin",
      cta: "Simulate & Approve",
    },
    {
      num: 6,
      title: "Reversible SOAR & Blockchain",
      plain:
        "Executes safe reversible actions and seals audit logs in a SHA-256 chain + Merkle/Blockchain root.",
      metric: `${snapshot?.anchors.length ?? 0} Merkle anchor(s)`,
      tab: "blockchain",
      cta: "Verify Audit Chain",
    },
  ];

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
        <div>
          <strong>New to SOC / Cybersecurity?</strong> Start here: SENTINEL-X never lets AI blindly
          block servers. Every alert is connected in a <strong>Knowledge Graph</strong>, verified
          against <strong>real raw events</strong>, tested inside a <strong>Digital Twin</strong>,
          and recorded in a <strong>Tamper-Evident Ledger</strong>.
        </div>
        <button className="primary" disabled={busy} onClick={onSeedDemo}>
          {busy ? "Running Full Pipeline..." : "Run Guided Demo Scenario"}
        </button>
      </div>

      {/* 6-Stage Plain-English Pipeline */}
      <div className="card">
        <h3>How SENTINEL-X Protects Your Infrastructure (6-Stage Autonomous Flow)</h3>
        <div className="pipeline-grid">
          {stages.map((s) => (
            <div key={s.num} className="step-card">
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
                  <span className="step-num">{s.num}</span>
                  <strong>{s.title}</strong>
                </div>
                <p className="muted" style={{ margin: "0 0 8px" }}>
                  {s.plain}
                </p>
                <div className="mono muted">{s.metric}</div>
              </div>
              <button className="sm" onClick={() => onNavigate(s.tab)}>
                {s.cta} -&gt;
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Actionable Priorities + Verified vs Unverified Intel */}
      <div className="grid-2">
        <div className="card">
          <h3>What Needs Your Attention Right Now</h3>
          {criticalCases.length === 0 && pendingApprovals.length === 0 ? (
            <p className="muted">
              No high-severity incidents or pending approvals yet. Click{" "}
              <strong>Run Guided Demo Scenario</strong> above to simulate a multi-stage attack
              (port scan + brute-force compromise + C2 beacon + deception canary).
            </p>
          ) : (
            <>
              {criticalCases.slice(0, 4).map((c) => (
                <div
                  key={c.case_id}
                  className="list-item clickable"
                  onClick={() => onNavigate("incidents")}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <strong>{c.title}</strong>
                    <span className="badge badge-danger">{c.severity_label}</span>
                  </div>
                  <div className="muted" style={{ marginTop: 4 }}>
                    Risk Score: {c.risk_score}/100 | Techniques:{" "}
                    {c.mitre_techniques.join(", ") || "evaluating"}
                  </div>
                </div>
              ))}
              {pendingApprovals.map((ap) => (
                <div
                  key={ap.approval_id}
                  className="list-item clickable"
                  onClick={() => onNavigate("twin")}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <strong>
                      Approval Needed: {ap.action_type} -&gt; {ap.target}
                    </strong>
                    <span className="badge badge-warn">pending</span>
                  </div>
                  <div className="muted" style={{ marginTop: 4 }}>
                    Twin Blast Radius: {ap.operational_impact_score}/100
                  </div>
                </div>
              ))}
            </>
          )}
        </div>

        <div className="card">
          <h3>Threat Intelligence (Verified vs Unverified Claims)</h3>
          <p className="muted">
            SENTINEL-X separates curated internal intelligence from unverified external claims so
            unverified feeds never trigger automatic containment.
          </p>
          {(snapshot?.intel_indicators ?? []).map((ioc) => (
            <div key={ioc.indicator_value} className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <strong className="mono">{ioc.indicator_value}</strong>
                <span className={`badge ${ioc.verified ? "badge-ok" : "badge-warn"}`}>
                  {ioc.verified ? "Verified Intel" : "Unverified Claim"}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 4 }}>
                {ioc.verdict.toUpperCase()} ({(ioc.confidence * 100).toFixed(0)}% conf) —{" "}
                {ioc.notes}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
