import { useMemo, useState } from "react";
import { CasePrecisionBrief, DashboardSnapshot, sentinelApi } from "../api";
import { DottedTerrainCanvas } from "./DottedTerrainCanvas";

interface ReferenceHeroConsoleProps {
  token: string;
  snapshot: DashboardSnapshot | null;
  selectedCaseId: string;
  onSelectCase: (id: string) => void;
  onJumpToStage: (stageId: string) => void;
  onOpenFullGraph: () => void;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

function CircularGauge({
  value,
  max,
  label,
  sublabel,
  strokeColor,
}: {
  value: number;
  max: number;
  label: string;
  sublabel: string;
  strokeColor: string;
}) {
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const ratio = Math.max(0.08, Math.min(1, value / Math.max(1, max)));
  const dashOffset = circumference * (1 - ratio);

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center" }}>
      <svg width="96" height="96" viewBox="0 0 96 96">
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke="rgba(255,255,255,0.07)"
          strokeWidth="7"
        />
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 48 48)"
          style={{
            transition: "stroke-dashoffset 0.7s ease",
            filter: `drop-shadow(0 0 6px ${strokeColor})`,
          }}
        />
        <text
          x="48"
          y="53"
          textAnchor="middle"
          fill="#f8fafc"
          fontSize="21"
          fontWeight="700"
          style={{ fontVariantNumeric: "tabular-nums" }}
        >
          {value}
        </text>
      </svg>
      <div style={{ fontSize: "0.69rem", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.04em", color: "#cbd5e1", marginTop: 2 }}>
        {label}
      </div>
      <div className="muted" style={{ fontSize: "0.68rem" }}>
        {sublabel}
      </div>
    </div>
  );
}

function MiniSparkline({ color, points }: { color: string; points: number[] }) {
  const w = 110;
  const h = 28;
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const span = Math.max(1, max - min);
  const d = points
    .map((p, idx) => {
      const x = (idx / Math.max(1, points.length - 1)) * w;
      const y = h - 4 - ((p - min) / span) * (h - 8);
      return `${idx === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`;
    })
    .join(" ");

  return (
    <svg width="100%" height={h} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none">
      <path d={d} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

export function ReferenceHeroConsole({
  token,
  snapshot,
  selectedCaseId,
  onSelectCase,
  onJumpToStage,
  onOpenFullGraph,
  onRefresh,
  onError,
}: ReferenceHeroConsoleProps) {
  const [zoneTab, setZoneTab] = useState<"all" | "zones" | "hosts">("all");
  const [rightTab, setRightTab] = useState<"remediation" | "alerts" | "rules">("remediation");
  const [heroMode, setHeroMode] = useState<"topology" | "hex">("topology");
  const [queueBusy, setQueueBusy] = useState<string>("");

  const cases = snapshot?.cases ?? [];
  const activeCase = useMemo(
    () => cases.find((c) => c.case_id === selectedCaseId) ?? cases[0] ?? null,
    [cases, selectedCaseId]
  );

  const activeBrief: CasePrecisionBrief | null = useMemo(() => {
    if (!activeCase || !snapshot?.precision_briefs) return null;
    return snapshot.precision_briefs[activeCase.case_id] ?? null;
  }, [activeCase, snapshot]);

  // Aggregate unique problem sets & system localization across ALL active cases
  const allBriefs = useMemo(
    () => Object.values(snapshot?.precision_briefs ?? {}),
    [snapshot?.precision_briefs]
  );

  const totalProblemSets = useMemo(
    () => allBriefs.reduce((acc, b) => acc + (b.problem_sets?.length ?? 0), 0),
    [allBriefs]
  );

  const pendingApprovals = useMemo(
    () => (snapshot?.approvals ?? []).filter((a) => a.approval_status === "pending").length,
    [snapshot?.approvals]
  );

  // Build Zone status list matching reference left bottom "Config Status by Environment"
  const zoneStatusRows = useMemo(() => {
    const baseZones = [
      { name: "corp-identity", hosts: ["auth-idp-01", "ad-dc-01"], defaultRisk: 0 },
      { name: "dmz-edge", hosts: ["srv-bastion-01", "edge-gw-01"], defaultRisk: 0 },
      { name: "internal-eng", hosts: ["ws-eng-01", "ws-eng-02"], defaultRisk: 0 },
      { name: "billing-core", hosts: ["srv-app-02", "db-core-01"], defaultRisk: 0 },
      { name: "deception-vlan", hosts: ["decoy-fileserver-01"], defaultRisk: 0 },
    ];
    const impactedHosts = new Set<string>();
    const impactedZones = new Set<string>();
    const zoneToCase = new Map<string, string>();
    for (const brief of allBriefs) {
      for (const h of brief.system_localization.hosts) impactedHosts.add(h);
      for (const z of brief.system_localization.zones) {
        impactedZones.add(z);
        if (!zoneToCase.has(z)) zoneToCase.set(z, brief.case_id);
      }
    }
    return baseZones.map((row) => {
      const hitHosts = row.hosts.filter((h) => impactedHosts.has(h)).length;
      const impacted = impactedZones.has(row.name) || hitHosts > 0;
      return {
        ...row,
        impacted,
        hitHosts,
        caseId: zoneToCase.get(row.name) ?? cases[0]?.case_id ?? "",
      };
    });
  }, [allBriefs, cases]);

  // Problem effort distribution bars (matching left middle panel of reference video)
  const effortRows = useMemo(() => {
    const categories = [
      { label: "Identity & Auth Attacks", auto: 78, match: ["auth", "brute", "credential"] },
      { label: "C2 & Network Beaconing", auto: 84, match: ["c2", "beacon", "dns", "scan"] },
      { label: "Deception / Canary Traps", auto: 92, match: ["canary", "deception", "decoy"] },
      { label: "Process & Host Drift", auto: 66, match: ["process", "temp", "ml", "lateral"] },
    ];
    return categories.map((cat) => {
      let count = 0;
      for (const b of allBriefs) {
        for (const p of b.problem_sets) {
          const hay = `${p.problem_name} ${p.detector_type}`.toLowerCase();
          if (cat.match.some((m) => hay.includes(m))) count += 1;
        }
      }
      return { ...cat, count };
    });
  }, [allBriefs]);

  // Topology anchors matching reference Environment Map curved stems & glowing nodes
  const heroNodes = useMemo(() => {
    const impactedZones = new Set<string>();
    for (const b of allBriefs) {
      for (const z of b.system_localization.zones) impactedZones.add(z);
    }
    return [
      { id: "dmz-edge", label: "DMZ Edge", metric: "1.2k", x: 115, y: 175, baseY: 235, status: impactedZones.has("dmz-edge") ? "danger" : "ok" },
      { id: "corp-identity", label: "Identity", metric: "1.8k", x: 255, y: 110, baseY: 220, status: impactedZones.has("corp-identity") ? "warn" : "ok" },
      { id: "internal-eng", label: "Internal Eng", metric: "2.4k", x: 405, y: 132, baseY: 230, status: impactedZones.has("internal-eng") ? "danger" : "warn" },
      { id: "billing-core", label: "Core DB", metric: "1.5k", x: 550, y: 92, baseY: 215, status: impactedZones.has("billing-core") ? "warn" : "ok" },
      { id: "deception-vlan", label: "Deception", metric: "0.9k", x: 685, y: 158, baseY: 235, status: impactedZones.has("deception-vlan") ? "danger" : "ok" },
    ];
  }, [allBriefs]);

  // Hex severity matrix cells (frame 00:08–00:18 style)
  const hexCells = useMemo(() => {
    const alerts = snapshot?.alerts ?? [];
    const crit = alerts.filter((a) => a.severity_label === "critical" || a.severity_label === "high").length;
    const med = alerts.filter((a) => a.severity_label === "medium").length;
    const total = 36;
    const cells: Array<{ col: number; row: number; tone: string }> = [];
    for (let i = 0; i < total; i++) {
      const col = i % 12;
      const row = Math.floor(i / 12);
      let tone = "#10b981";
      if (i < Math.min(10, crit * 2 + 2)) tone = "#f43f5e";
      else if (i < Math.min(20, crit * 2 + med * 2 + 6)) tone = "#f59e0b";
      cells.push({ col, row, tone });
    }
    return cells;
  }, [snapshot?.alerts]);

  const statusColor = (status: string) =>
    status === "danger" ? "#f43f5e" : status === "warn" ? "#f59e0b" : "#34d399";

  async function quickApplyPolicy(actionType: string, target: string) {
    if (!activeCase) return;
    try {
      setQueueBusy(`${actionType}-${target}`);
      onError("");
      await sentinelApi.evaluatePolicy(token, activeCase.case_id, actionType, target);
      await onRefresh();
      onJumpToStage("stage-soar");
    } catch (err) {
      onError(err instanceof Error ? err.message : "Policy queue failed");
    } finally {
      setQueueBusy("");
    }
  }

  return (
    <div className="bento-replica">
      {/* LEFT COLUMN: Gauges, Problem Distribution & System Localization */}
      <div className="bento-col">
        <div className="card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
            <span className="live-dot" />
            <span className="mono" style={{ fontSize: "0.7rem", color: "var(--accent-bright)" }}>
              LIVE AUTONOMOUS SOC
            </span>
          </div>
          <h2 style={{ fontSize: "1.18rem", lineHeight: 1.25, marginBottom: 4 }}>
            Security &amp; Threat Drift Intelligence
          </h2>
          <p className="muted" style={{ margin: "0 0 12px", fontSize: "0.78rem" }}>
            Monitoring {snapshot?.counts.events ?? 0} normalized OCSF events across{" "}
            {cases.length} correlated incidents.
          </p>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: 10,
              padding: "10px 6px",
              borderRadius: 10,
              background: "rgba(5, 10, 13, 0.7)",
              border: "1px solid var(--border)",
            }}
          >
            <CircularGauge
              value={snapshot?.counts.alerts ?? 0}
              max={Math.max(12, (snapshot?.counts.alerts ?? 0) + 5)}
              label="Active Alerts"
              sublabel="Problem Signals"
              strokeColor="#f59e0b"
            />
            <CircularGauge
              value={snapshot?.full_graph.node_count ?? 0}
              max={Math.max(70, (snapshot?.full_graph.node_count ?? 0) + 15)}
              label="Graph Nodes"
              sublabel="Evidence Linked"
              strokeColor="#34d399"
            />
          </div>
        </div>

        {/* Problem Resolution Effort Distribution */}
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <h4 style={{ margin: 0, fontSize: "0.86rem" }}>Problem Resolution Distribution</h4>
            <span className="muted mono" style={{ fontSize: "0.7rem" }}>
              {totalProblemSets} sets
            </span>
          </div>
          {effortRows.map((row) => (
            <div key={row.label} style={{ marginBottom: 10 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.76rem", marginBottom: 4 }}>
                <span style={{ color: "#d1fae5" }}>{row.label}</span>
                <span className="mono muted">
                  {row.auto}% Auto ({row.count})
                </span>
              </div>
              <div className="bar-track">
                <div className="bar-fill" style={{ width: `${row.auto}%`, background: "#10b981" }} />
                <div className="bar-fill" style={{ width: `${100 - row.auto}%`, background: "#f59e0b" }} />
              </div>
            </div>
          ))}
          <div style={{ display: "flex", gap: 14, fontSize: "0.71rem", color: "var(--muted)", marginTop: 6 }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#10b981" }} />
              Automated Detection
            </span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: "#f59e0b" }} />
              Human Gated
            </span>
          </div>
        </div>

        {/* System Localization Status by Zone */}
        <div className="card" style={{ flex: 1 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
            <h4 style={{ margin: 0, fontSize: "0.86rem" }}>Localization by Zone</h4>
            <div style={{ display: "flex", gap: 4 }}>
              {(["all", "zones", "hosts"] as const).map((t) => (
                <button
                  key={t}
                  className="sm"
                  style={{
                    padding: "2px 7px",
                    fontSize: "0.68rem",
                    borderColor: zoneTab === t ? "var(--accent-bright)" : "transparent",
                    background: zoneTab === t ? "rgba(16,185,129,0.16)" : "transparent",
                  }}
                  onClick={() => setZoneTab(t)}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          {zoneStatusRows.map((z) => (
            <div
              key={z.name}
              className="list-item clickable"
              style={{
                padding: "8px 10px",
                marginBottom: 7,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
              onClick={() => {
                if (z.caseId) onSelectCase(z.caseId);
                onJumpToStage("stage-localization");
              }}
            >
              <div>
                <div className="mono" style={{ fontSize: "0.78rem", fontWeight: 600 }}>
                  {z.name}
                </div>
                {zoneTab !== "zones" && (
                  <div className="muted" style={{ fontSize: "0.7rem" }}>
                    {z.hosts.join(", ")}
                  </div>
                )}
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: "50%",
                    background: z.impacted ? "#f43f5e" : "#34d399",
                    boxShadow: z.impacted ? "0 0 8px #f43f5e" : "0 0 6px #34d399",
                  }}
                />
                <span className={`badge ${z.impacted ? "badge-danger" : "badge-ok"}`}>
                  {z.impacted ? "Impacted" : "Nominal"}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* CENTER HERO STAGE: Top KPIs + 3D Wave Knowledge Map + Micro Charts + Ops Overview */}
      <div className="bento-col">
        {/* Top 3 KPI Strip */}
        <div className="hero-top-kpis">
          <div className="card" style={{ padding: "11px 14px" }}>
            <div className="kpi-label">Grounded Evidence</div>
            <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginTop: 3 }}>
              <span className="ops-num">{snapshot?.counts.events ?? 0}</span>
              <span className="badge badge-ok">OCSF Verified</span>
            </div>
          </div>
          <div className="card" style={{ padding: "11px 14px" }}>
            <div className="kpi-label">Knowledge Graph Links</div>
            <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginTop: 3 }}>
              <span className="ops-num">{snapshot?.full_graph.edge_count ?? 0}</span>
              <span className="muted mono" style={{ fontSize: "0.74rem" }}>
                {snapshot?.full_graph.shared_suspicious_entities.length ?? 0} shared hubs
              </span>
            </div>
          </div>
          <div className="card" style={{ padding: "11px 14px" }}>
            <div className="kpi-label">NIST CSF / AI RMF</div>
            <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginTop: 3 }}>
              <span className="ops-num" style={{ color: "var(--accent-bright)" }}>
                {snapshot?.posture.overall_csf_score ?? 0}%
              </span>
              <span className="muted mono" style={{ fontSize: "0.74rem" }}>
                AI RMF {snapshot?.posture.overall_ai_rmf_score ?? 0}%
              </span>
            </div>
          </div>
        </div>

        {/* HERO TOPOLOGY CANVAS (Exact visual center of the reference video!) */}
        <div
          className="card card-emerald-glow"
          style={{ padding: 0, overflow: "hidden", position: "relative" }}
        >
          <div
            style={{
              padding: "12px 16px 6px",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 8,
              position: "relative",
              zIndex: 4,
            }}
          >
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <strong style={{ fontSize: "0.95rem" }}>
                  Live Environment &amp; Threat Topology Map
                </strong>
                <span className="badge badge-ok">
                  <span className="live-dot" /> Live Telemetry Wave
                </span>
              </div>
              <div className="muted" style={{ fontSize: "0.76rem" }}>
                Real-time infrastructure attack vectors across zones &mdash; click any node or
                open full interactive physics graph
              </div>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className={`sm ${heroMode === "topology" ? "primary" : ""}`}
                onClick={() => setHeroMode("topology")}
              >
                Topology Map
              </button>
              <button
                className={`sm ${heroMode === "hex" ? "primary" : ""}`}
                onClick={() => setHeroMode("hex")}
              >
                Severity Matrix
              </button>
              <button className="sm" onClick={onOpenFullGraph}>
                Full Live Graph &rarr;
              </button>
            </div>
          </div>

          <div style={{ position: "relative", height: 292, background: "#04080a" }}>
            <DottedTerrainCanvas height={292} active />

            {heroMode === "topology" ? (
              <svg
                viewBox="0 0 800 280"
                style={{ position: "relative", zIndex: 3, width: "100%", height: "100%" }}
              >
                <defs>
                  <linearGradient id="splineGlow" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#10b981" stopOpacity="0.85" />
                    <stop offset="50%" stopColor="#f59e0b" stopOpacity="0.9" />
                    <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.9" />
                  </linearGradient>
                </defs>

                {/* Curved glowing telemetry splines connecting infrastructure zones */}
                {heroNodes.slice(0, -1).map((n, idx) => {
                  const next = heroNodes[idx + 1];
                  const cx = (n.x + next.x) / 2;
                  const cy = Math.min(n.y, next.y) - 38;
                  const pathD = `M ${n.x} ${n.y} Q ${cx} ${cy} ${next.x} ${next.y}`;
                  return (
                    <g key={`link-${n.id}`}>
                      <path
                        d={pathD}
                        fill="none"
                        stroke="url(#splineGlow)"
                        strokeWidth="2.2"
                        className="edge-live-flow"
                      />
                      <circle r="3.4" fill="#34d399">
                        <animateMotion
                          dur={`${1.8 + idx * 0.35}s`}
                          repeatCount="indefinite"
                          path={pathD}
                        />
                      </circle>
                    </g>
                  );
                })}

                {/* Cross-attack lateral spline DMZ -> Deception */}
                <path
                  d={`M ${heroNodes[0].x} ${heroNodes[0].y} Q 400 225 ${heroNodes[4].x} ${heroNodes[4].y}`}
                  fill="none"
                  stroke="#f43f5e"
                  strokeOpacity="0.55"
                  strokeWidth="1.6"
                  className="edge-attack-path"
                />

                {/* Vertical Pin Stems + Glowing Nodes matching reference video */}
                {heroNodes.map((n) => {
                  const col = statusColor(n.status);
                  return (
                    <g
                      key={n.id}
                      style={{ cursor: "pointer" }}
                      onClick={() => onJumpToStage("stage-graph")}
                    >
                      <line
                        x1={n.x}
                        y1={n.y}
                        x2={n.x}
                        y2={n.baseY}
                        stroke={col}
                        strokeWidth="1.5"
                        strokeOpacity="0.7"
                      />
                      <circle cx={n.x} cy={n.baseY} r="3" fill={col} fillOpacity="0.85" />
                      <circle
                        cx={n.x}
                        cy={n.y}
                        r="19"
                        fill="none"
                        stroke={col}
                        strokeWidth="1.5"
                        className="node-halo-pulse"
                      />
                      <circle
                        cx={n.x}
                        cy={n.y}
                        r="14"
                        fill="#071014"
                        stroke={col}
                        strokeWidth="2.4"
                      />
                      <text
                        x={n.x}
                        y={n.y - 22}
                        textAnchor="middle"
                        fill="#94a3b8"
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {n.metric}
                      </text>
                      <text
                        x={n.x}
                        y={n.y + 30}
                        textAnchor="middle"
                        fill="#f1f5f9"
                        fontSize="11"
                        fontWeight="600"
                      >
                        {n.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            ) : (
              <div
                style={{
                  position: "relative",
                  zIndex: 3,
                  height: "100%",
                  display: "grid",
                  placeItems: "center",
                  padding: 20,
                }}
              >
                <div style={{ textAlign: "center" }}>
                  <div className="mono muted" style={{ marginBottom: 10 }}>
                    LIVE TELEMETRY RISK HEAT MATRIX ({snapshot?.counts.alerts ?? 0} CORRELATED SIGNALS)
                  </div>
                  <svg width="420" height="120" viewBox="0 0 420 120">
                    {hexCells.map((cell, idx) => {
                      const x = 22 + cell.col * 32 + (cell.row % 2 === 1 ? 16 : 0);
                      const y = 24 + cell.row * 30;
                      const pts = Array.from({ length: 6 }, (_, k) => {
                        const ang = (Math.PI / 3) * k - Math.PI / 6;
                        return `${(x + 12 * Math.cos(ang)).toFixed(1)},${(y + 12 * Math.sin(ang)).toFixed(1)}`;
                      }).join(" ");
                      return (
                        <polygon
                          key={idx}
                          points={pts}
                          fill={cell.tone}
                          fillOpacity="0.82"
                          stroke="#05080b"
                          strokeWidth="1.5"
                        />
                      );
                    })}
                  </svg>
                </div>
              </div>
            )}

            {/* Legend strip at bottom of Hero Map */}
            <div
              style={{
                position: "absolute",
                bottom: 8,
                left: 16,
                right: 16,
                zIndex: 4,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                fontSize: "0.72rem",
                color: "var(--muted)",
              }}
            >
              <div style={{ display: "flex", gap: 14 }}>
                <span>
                  <span style={{ color: "#34d399" }}>●</span> Nominal / Protected
                </span>
                <span>
                  <span style={{ color: "#f59e0b" }}>●</span> Investigating Drift
                </span>
                <span>
                  <span style={{ color: "#f43f5e" }}>●</span> Compromised / Alert
                </span>
              </div>
              <span className="mono">
                Audit Chain: {snapshot?.audit_verify.checked_records ?? 0} verified records
              </span>
            </div>
          </div>

          {/* Side-by-Side Micro Activity Bar + Hex Index Charts (frame 00:00 bottom of hero) */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: 12,
              padding: "12px 16px",
              borderTop: "1px solid var(--border)",
              background: "rgba(7, 12, 15, 0.86)",
            }}
          >
            <div>
              <div className="muted" style={{ fontSize: "0.72rem", marginBottom: 6 }}>
                Telemetry &amp; Rule Trigger Cadence
              </div>
              <div style={{ display: "flex", alignItems: "flex-end", gap: 4, height: 34 }}>
                {[35, 62, 48, 88, 72, 50, 94, 65, 42, 78, 56, 85, 68, 90].map((v, i) => (
                  <div
                    key={i}
                    style={{
                      flex: 1,
                      height: `${v}%`,
                      borderRadius: "2px 2px 0 0",
                      background: i % 5 === 3 ? "#34d399" : "rgba(52, 211, 153, 0.38)",
                    }}
                  />
                ))}
              </div>
            </div>

            <div>
              <div className="muted" style={{ fontSize: "0.72rem", marginBottom: 6 }}>
                Incident Risk &amp; Drift Severity Index
              </div>
              <div style={{ display: "flex", alignItems: "flex-end", gap: 4, height: 34 }}>
                {[18, 30, 52, 24, 68, 92, 44, 76, 84, 38, 60, 48, 95, 32].map((v, i) => (
                  <div
                    key={i}
                    style={{
                      flex: 1,
                      height: `${v}%`,
                      borderRadius: "2px 2px 0 0",
                      background: v > 80 ? "#f43f5e" : v > 55 ? "#f59e0b" : "#10b981",
                    }}
                  />
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Bottom 4-Tile Operations Overview (exact match to reference bottom center) */}
        <div className="ops-grid-4">
          <div className="ops-tile">
            <div className="kpi-label">Events Ingested</div>
            <div className="ops-num" style={{ color: "#34d399", margin: "4px 0" }}>
              {snapshot?.counts.events ?? 0}
            </div>
            <MiniSparkline color="#34d399" points={[4, 7, 6, 10, 9, 13, 15]} />
          </div>
          <div className="ops-tile">
            <div className="kpi-label">Verified Signals</div>
            <div className="ops-num" style={{ color: "#2dd4bf", margin: "4px 0" }}>
              {snapshot?.counts.alerts ?? 0}
            </div>
            <MiniSparkline color="#2dd4bf" points={[2, 3, 5, 4, 6, 7, 7]} />
          </div>
          <div className="ops-tile">
            <div className="kpi-label">Problem Sets</div>
            <div className="ops-num" style={{ color: "#f59e0b", margin: "4px 0" }}>
              {totalProblemSets}
            </div>
            <MiniSparkline color="#f59e0b" points={[1, 3, 2, 4, 5, 6, totalProblemSets || 3]} />
          </div>
          <div className="ops-tile">
            <div className="kpi-label">Pending Approvals</div>
            <div className="ops-num" style={{ color: "#f43f5e", margin: "4px 0" }}>
              {pendingApprovals}
            </div>
            <MiniSparkline color="#f43f5e" points={[0, 1, 2, 1, 3, 2, pendingApprovals]} />
          </div>
        </div>
      </div>

      {/* RIGHT COLUMN: AI-Powered Remediation Cards + Recent Activity Feed */}
      <div className="bento-col bento-right-col">
        <div className="card">
          <div style={{ display: "flex", gap: 6, marginBottom: 12 }}>
            {(["remediation", "alerts", "rules"] as const).map((tab) => (
              <button
                key={tab}
                className={`sm ${rightTab === tab ? "primary" : ""}`}
                onClick={() => setRightTab(tab)}
              >
                {tab === "remediation" ? "AI Remediation" : tab === "alerts" ? "Alerts" : "Rules"}
              </button>
            ))}
          </div>

          {rightTab === "remediation" && (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                <h4 style={{ margin: 0, fontSize: "0.86rem" }}>AI-Powered Remediation</h4>
                <span className="badge badge-info">
                  {activeBrief?.twin_containment_options.length ?? 0} options
                </span>
              </div>

              {(activeBrief?.twin_containment_options ?? []).slice(0, 3).map((opt, idx) => (
                <div
                  key={`${opt.action_type}-${opt.target}`}
                  className={`remed-card ${idx === 0 ? "ok" : "warn"}`}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <strong style={{ fontSize: "0.8rem" }}>
                      {opt.action_type.replace(/_/g, " ")}: {opt.target}
                    </strong>
                    <span className="mono" style={{ fontSize: "0.7rem", color: "#34d399" }}>
                      impact {opt.operational_impact_score}
                    </span>
                  </div>
                  <div className="muted" style={{ fontSize: "0.73rem", margin: "4px 0 8px" }}>
                    {opt.attack_path_disrupted ? "Disrupts lateral attack path" : "Reduces exposure"}
                    {" • Risk drop -"}{opt.residual_risk_reduction}
                  </div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      className="sm primary"
                      disabled={queueBusy === `${opt.action_type}-${opt.target}`}
                      onClick={() => quickApplyPolicy(opt.action_type, opt.target)}
                    >
                      {queueBusy === `${opt.action_type}-${opt.target}` ? "Queuing..." : "Apply Policy"}
                    </button>
                    <button className="sm" onClick={() => onJumpToStage("stage-localization")}>
                      Localize
                    </button>
                  </div>
                </div>
              ))}

              <div className="remed-card ok" style={{ marginBottom: 0 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                  <strong style={{ fontSize: "0.8rem" }}>Merkle Audit Integrity Check</strong>
                  <span className="badge badge-ok">
                    {snapshot?.audit_verify.valid ? "Valid" : "Check"}
                  </span>
                </div>
                <div className="muted" style={{ fontSize: "0.73rem", margin: "4px 0 6px" }}>
                  SHA-256 chain sealed ({snapshot?.audit_verify.checked_records ?? 0} events)
                </div>
                <button className="sm" onClick={() => onJumpToStage("stage-governance")}>
                  Verify Inclusion Proof &rarr;
                </button>
              </div>
            </>
          )}

          {rightTab === "alerts" && (
            <div style={{ maxHeight: 280, overflowY: "auto" }}>
              {(snapshot?.alerts ?? []).slice(0, 6).map((a) => (
                <div key={a.alert_id} className="list-item" style={{ padding: 9 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <strong style={{ fontSize: "0.79rem" }}>{a.title}</strong>
                    <span className="badge badge-warn">{a.severity_label}</span>
                  </div>
                  <div className="mono muted" style={{ fontSize: "0.7rem", marginTop: 4 }}>
                    {a.mitre_techniques.join(", ") || "ML Anomaly"} | conf{" "}
                    {Math.round(a.confidence * 100)}%
                  </div>
                </div>
              ))}
            </div>
          )}

          {rightTab === "rules" && (
            <div style={{ maxHeight: 280, overflowY: "auto" }}>
              {(snapshot?.rules ?? []).slice(0, 6).map((r) => (
                <div key={r.rule_id} className="list-item" style={{ padding: 9 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <strong style={{ fontSize: "0.79rem" }}>{r.title}</strong>
                    <span className={`badge ${r.enabled ? "badge-ok" : "badge-warn"}`}>
                      {r.level}
                    </span>
                  </div>
                  <div className="mono muted" style={{ fontSize: "0.7rem", marginTop: 4 }}>
                    {r.mitre_techniques.join(", ")}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent Grounded Activity Feed */}
        <div className="card" style={{ flex: 1 }}>
          <h4 style={{ margin: "0 0 10px", fontSize: "0.86rem" }}>Recent Grounded Activity</h4>
          {(snapshot?.recent_audit ?? []).slice(0, 5).map((rec) => (
            <div
              key={rec.audit_id}
              style={{
                display: "flex",
                gap: 9,
                alignItems: "flex-start",
                padding: "7px 0",
                borderBottom: "1px solid rgba(255,255,255,0.05)",
              }}
            >
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: "50%",
                  marginTop: 5,
                  flexShrink: 0,
                  background: rec.outcome === "success" ? "#34d399" : "#f59e0b",
                }}
              />
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: "0.78rem", fontWeight: 600 }}>
                  {rec.action} ({rec.resource_type})
                </div>
                <div className="mono muted" style={{ fontSize: "0.69rem" }}>
                  seq #{rec.seq} &bull; {rec.actor} &bull; {rec.timestamp.slice(11, 19)} UTC
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
