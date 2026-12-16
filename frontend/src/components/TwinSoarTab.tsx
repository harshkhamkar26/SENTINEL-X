import { useEffect, useState } from "react";
import {
  CaseItem,
  PolicyEvaluation,
  SOARActionItem,
  TwinSimulationResult,
  TwinTopologySnapshot,
  sentinelApi,
} from "../api";

interface TwinSoarTabProps {
  token: string;
  cases: CaseItem[];
  selectedCaseId: string;
  approvals: PolicyEvaluation[];
  soarActions: SOARActionItem[];
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

const NODE_COORDS: Record<string, { x: number; y: number; label: string }> = {
  "ws-eng-01": { x: 80, y: 70, label: "ws-eng-01 (Eng)" },
  "ws-eng-02": { x: 80, y: 170, label: "ws-eng-02 (Eng)" },
  "srv-bastion-01": { x: 250, y: 120, label: "srv-bastion-01 (DMZ)" },
  "srv-app-02": { x: 430, y: 120, label: "srv-app-02 (Billing)" },
  "db-core-01": { x: 600, y: 120, label: "db-core-01 (Ledger DB)" },
  "decoy-fileserver-01": { x: 250, y: 225, label: "decoy-fileserver-01 (Honeypot)" },
};

export function TwinSoarTab({
  token,
  cases,
  selectedCaseId,
  approvals,
  soarActions,
  onRefresh,
  onError,
}: TwinSoarTabProps) {
  const [topology, setTopology] = useState<TwinTopologySnapshot | null>(null);
  const [actionType, setActionType] = useState<string>("isolate_host");
  const [target, setTarget] = useState<string>("srv-bastion-01");
  const [simResult, setSimResult] = useState<TwinSimulationResult | null>(null);

  useEffect(() => {
    if (!token) return;
    sentinelApi
      .getTwinSnapshot(token)
      .then(setTopology)
      .catch((e) => onError(String(e)));
  }, [token]);

  const affectedSet = new Set(simResult?.affected_assets ?? []);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Why Digital Twin + Policy Gate Matters:</strong> If an AI blindly isolates{" "}
        <span className="mono">srv-bastion-01</span>, it can break downstream{" "}
        <span className="mono">billing-api</span> and <span className="mono">db-core-01</span>.
        The synthetic Digital Twin calculates operational blast radius first, and our{" "}
        <strong>Fail-Closed Policy Engine</strong> requires explicit human approval before any
        reversible SOAR containment runs.
      </div>

      {/* Visual Twin Topology + What-If Simulator */}
      <div className="grid-2">
        <div className="card">
          <h3>Synthetic Infrastructure Digital Twin</h3>
          <svg
            viewBox="0 0 690 265"
            style={{ width: "100%", background: "#070c16", borderRadius: 10, border: "1px solid var(--border)" }}
          >
            {(topology?.dependencies ?? []).map((dep) => {
              const s = NODE_COORDS[dep.from];
              const t = NODE_COORDS[dep.to];
              if (!s || !t) return null;
              const impacted = affectedSet.has(dep.from) && affectedSet.has(dep.to);
              return (
                <line
                  key={`${dep.from}-${dep.to}`}
                  x1={s.x}
                  y1={s.y}
                  x2={t.x}
                  y2={t.y}
                  stroke={impacted ? "#fb7185" : "#334155"}
                  strokeWidth={impacted ? 2.5 : 1.5}
                />
              );
            })}
            {Object.entries(NODE_COORDS).map(([id, pos]) => {
              const impacted = affectedSet.has(id);
              const isDecoy = id.startsWith("decoy");
              return (
                <g key={id} transform={`translate(${pos.x}, ${pos.y})`}>
                  <rect
                    x={-64}
                    y={-20}
                    width={128}
                    height={40}
                    rx={8}
                    fill={impacted ? "rgba(251, 113, 133, 0.22)" : "#0f172a"}
                    stroke={impacted ? "#fb7185" : isDecoy ? "#fbbf24" : "#38bdf8"}
                    strokeWidth={impacted ? 2.2 : 1.4}
                  />
                  <text textAnchor="middle" dy="4" fill="#f1f5f9" fontSize="10" fontWeight="600">
                    {pos.label}
                  </text>
                </g>
              );
            })}
          </svg>
          <p className="muted" style={{ marginBottom: 0 }}>
            Red highlight = services disrupted if simulated containment executes. Isolated from
            production.
          </p>
        </div>

        <div className="card">
          <h3>What-If Blast Radius &amp; Policy Gate</h3>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
            <select value={actionType} onChange={(e) => setActionType(e.target.value)}>
              <option value="isolate_host">isolate_host (High Impact)</option>
              <option value="disable_user">disable_user (High Impact)</option>
              <option value="block_ip">block_ip (Low/Medium Impact)</option>
              <option value="create_ticket">create_ticket (Low Impact)</option>
              <option value="wipe_disk">wipe_disk (Test Policy Denial)</option>
            </select>
            <input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Target host, user, or IP"
            />
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
            <button
              className="primary"
              onClick={async () => {
                try {
                  onError("");
                  setSimResult(await sentinelApi.simulateTwin(token, actionType, target));
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Simulation failed");
                }
              }}
            >
              1. Simulate Blast Radius
            </button>
            <button
              disabled={!selectedCaseId && cases.length === 0}
              onClick={async () => {
                try {
                  onError("");
                  const cid = selectedCaseId || cases[0]?.case_id;
                  await sentinelApi.evaluatePolicy(token, cid, actionType, target);
                  await onRefresh();
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Policy evaluation failed");
                }
              }}
            >
              2. Submit to Deterministic Policy Gate
            </button>
          </div>

          {simResult && (
            <div className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <strong>
                  Operational Impact: {simResult.operational_impact_score}/100
                </strong>
                <span
                  className={`badge ${
                    simResult.operational_impact_score >= 60 ? "badge-danger" : "badge-ok"
                  }`}
                >
                  {simResult.operational_impact_score >= 60 ? "HIGH BLAST RADIUS" : "LOW IMPACT"}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 6 }}>
                Affected Services: {simResult.affected_services.join(", ") || "None"}
              </div>
              <div className="muted" style={{ marginTop: 4 }}>
                Risk Reduction: {simResult.residual_risk_reduction}% | Attack Disrupted:{" "}
                {simResult.attack_path_disrupted ? "YES" : "NO"}
              </div>
              {simResult.lower_impact_alternatives.length > 0 && (
                <div className="muted" style={{ marginTop: 6, color: "#fde68a" }}>
                  Lower-impact alternative: {simResult.lower_impact_alternatives.join("; ")}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Approvals & Reversible SOAR Execution */}
      <div className="grid-2">
        <div className="card">
          <h3>Policy Decisions &amp; Human Approval Queue ({approvals.length})</h3>
          {approvals.length === 0 && (
            <p className="muted">No policy evaluations submitted yet.</p>
          )}
          {approvals.map((ap) => (
            <div key={ap.approval_id} className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <strong>
                  {ap.action_type} -&gt; {ap.target}
                </strong>
                <span
                  className={`badge ${
                    ap.approval_status === "approved" || ap.approval_status === "executed"
                      ? "badge-ok"
                      : ap.approval_status === "rejected"
                        ? "badge-danger"
                        : "badge-warn"
                  }`}
                >
                  {ap.approval_status}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 4 }}>
                Policy: <strong>{ap.policy_decision}</strong> | Twin Impact:{" "}
                {ap.operational_impact_score}/100 | Rollback: {ap.rollback_plan}
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                {ap.approval_status === "pending" && (
                  <>
                    <button
                      className="sm primary"
                      onClick={async () => {
                        try {
                          onError("");
                          await sentinelApi.decideApproval(token, ap.approval_id, true);
                          await onRefresh();
                        } catch (err) {
                          onError(err instanceof Error ? err.message : "Approval failed");
                        }
                      }}
                    >
                      Approve
                    </button>
                    <button
                      className="sm danger"
                      onClick={async () => {
                        await sentinelApi.decideApproval(token, ap.approval_id, false);
                        await onRefresh();
                      }}
                    >
                      Reject
                    </button>
                  </>
                )}
                {ap.approval_status === "approved" && (
                  <button
                    className="sm primary"
                    onClick={async () => {
                      try {
                        onError("");
                        await sentinelApi.executeSoar(token, ap.approval_id);
                        await onRefresh();
                      } catch (err) {
                        onError(err instanceof Error ? err.message : "Execution failed");
                      }
                    }}
                  >
                    Execute Safe Lab Dry-Run
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>

        <div className="card">
          <h3>Executed SOAR Actions &amp; 1-Click Rollback ({soarActions.length})</h3>
          {soarActions.length === 0 && (
            <p className="muted">No SOAR actions executed yet.</p>
          )}
          {soarActions.map((act) => (
            <div key={act.action_id} className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                <strong>
                  {act.action_type} ({act.target})
                </strong>
                <span
                  className={`badge ${
                    act.status === "rolled_back" ? "badge-info" : "badge-ok"
                  }`}
                >
                  {act.status}
                </span>
              </div>
              <div className="mono muted" style={{ marginTop: 4 }}>
                adapter={act.adapter_name} | dry_run={String(act.dry_run)}
              </div>
              {act.status === "executed" && (
                <button
                  className="sm danger"
                  style={{ marginTop: 8 }}
                  onClick={async () => {
                    await sentinelApi.rollbackSoar(token, act.action_id);
                    await onRefresh();
                  }}
                >
                  Rollback Containment
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
