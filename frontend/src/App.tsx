import { FormEvent, useEffect, useState } from "react";
import {
  CaseItem,
  GraphSummary,
  InvestigationReport,
  login,
  MerkleAnchorItem,
  PolicyEvaluation,
  PostureAssessment,
  PredictiveRiskReport,
  sentinelApi,
  TwinSimulationResult,
  ValidationReport,
} from "./api";
import { AttackGraphCanvas } from "./components/AttackGraphCanvas";
import { BlockchainTab } from "./components/BlockchainTab";
import { MLTab } from "./components/MLTab";

type TabId = "cases" | "graph" | "ml" | "predictive" | "twin" | "blockchain" | "posture";

export default function App() {
  const [token, setToken] = useState<string>("");
  const [role, setRole] = useState<string>("");
  const [username, setUsername] = useState<string>("admin");
  const [password, setPassword] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [activeTab, setActiveTab] = useState<TabId>("cases");

  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>("");
  const [report, setReport] = useState<InvestigationReport | null>(null);
  const [graph, setGraph] = useState<GraphSummary | null>(null);
  const [posture, setPosture] = useState<PostureAssessment | null>(null);
  const [predictive, setPredictive] = useState<PredictiveRiskReport | null>(null);
  const [validation, setValidation] = useState<ValidationReport | null>(null);
  const [approvals, setApprovals] = useState<PolicyEvaluation[]>([]);
  const [twinResult, setTwinResult] = useState<TwinSimulationResult | null>(null);
  const [twinAction, setTwinAction] = useState<string>("isolate_host");
  const [twinTarget, setTwinTarget] = useState<string>("srv-bastion-01");
  const [auditValid, setAuditValid] = useState<{
    valid: boolean;
    checked_records: number;
    latest_hash?: string;
  } | null>(null);
  const [anchors, setAnchors] = useState<MerkleAnchorItem[]>([]);

  async function refreshAll(authToken: string) {
    try {
      setError("");
      const [caseList, postureData, predData, approvalList, auditRes, anchorList] =
        await Promise.all([
          sentinelApi.getCases(authToken),
          sentinelApi.getPosture(authToken),
          sentinelApi.getPredictiveRisk(authToken),
          sentinelApi.getApprovals(authToken),
          sentinelApi.verifyAudit(authToken),
          sentinelApi.listMerkleAnchors(authToken),
        ]);
      setCases(caseList);
      setPosture(postureData);
      setPredictive(predData);
      setApprovals(approvalList);
      setAuditValid(auditRes);
      setAnchors(anchorList);
      if (caseList.length > 0 && !selectedCaseId) {
        setSelectedCaseId(caseList[0].case_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SOC telemetry");
    }
  }

  useEffect(() => {
    if (!token || !selectedCaseId) return;
    Promise.all([
      sentinelApi.getInvestigations(token, selectedCaseId),
      sentinelApi.getCaseGraph(token, selectedCaseId),
    ])
      .then(([reports, g]) => {
        setReport(reports[0] ?? null);
        setGraph(g);
      })
      .catch((err) => setError(String(err)));
  }, [token, selectedCaseId]);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    try {
      setError("");
      const res = await login(username, password);
      setToken(res.access_token);
      setRole(res.role);
      await refreshAll(res.access_token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    }
  }

  if (!token) {
    return (
      <div className="app-shell" style={{ maxWidth: 440, marginTop: 80 }}>
        <div className="card">
          <h2>SENTINEL-X SOC Console</h2>
          <p className="muted">Sign in with your RBAC account to access live intelligence.</p>
          {error && <div className="error-banner">{error}</div>}
          <form onSubmit={handleLogin} style={{ display: "grid", gap: 12 }}>
            <input
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit" className="primary">
              Authenticate
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>SENTINEL-X</h1>
          <span>Autonomous Cybersecurity Intelligence & Controlled Defense ({role})</span>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            onClick={async () => {
              await sentinelApi.seedSynthetic(token);
              await sentinelApi.runDetection(token);
              await refreshAll(token);
            }}
          >
            Seed Demo & Detect
          </button>
          <button onClick={() => refreshAll(token)}>Refresh</button>
          <button
            className="primary"
            onClick={async () => {
              await sentinelApi.runDetection(token);
              await refreshAll(token);
            }}
          >
            Run Detection
          </button>
          <button onClick={() => setToken("")}>Sign Out</button>
        </div>
      </header>

      {error && <div className="error-banner">{error}</div>}

      <section className="kpi-grid">
        <div className="card">
          <div className="muted">NIST CSF 2.0 Score</div>
          <div className="kpi-value">{posture?.overall_csf_score ?? "--"}/100</div>
        </div>
        <div className="card">
          <div className="muted">NIST AI RMF Score</div>
          <div className="kpi-value">{posture?.overall_ai_rmf_score ?? "--"}/100</div>
        </div>
        <div className="card">
          <div className="muted">Active Cases</div>
          <div className="kpi-value">{cases.length}</div>
        </div>
        <div className="card">
          <div className="muted">Audit & Merkle Chain</div>
          <div className="kpi-value">
            <span className={`badge ${auditValid?.valid ? "badge-ok" : "badge-danger"}`}>
              {auditValid?.valid ? `VALID (${auditValid.checked_records})` : "TAMPERED"}
            </span>
          </div>
        </div>
      </section>

      <nav className="tabs">
        {(
          [
            ["cases", "Cases & Multi-Agent"],
            ["graph", "Knowledge Graph"],
            ["ml", "ML & SHAP"],
            ["predictive", "Predictive Risk"],
            ["twin", "Digital Twin & SOAR"],
            ["blockchain", "Blockchain & Audit"],
            ["posture", "Validation & Posture"],
          ] as Array<[TabId, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            className={activeTab === id ? "active-tab" : ""}
            onClick={() => setActiveTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      {activeTab === "cases" && (
        <div className="split-grid">
          <div className="card">
            <h3>Correlated Cases</h3>
            {cases.length === 0 && (
              <p className="muted">No cases yet. Click "Seed Demo & Detect" above to start.</p>
            )}
            {cases.map((c) => (
              <div
                key={c.case_id}
                className={`list-item ${c.case_id === selectedCaseId ? "selected" : ""}`}
                onClick={() => setSelectedCaseId(c.case_id)}
              >
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{c.title}</strong>
                  <span className="badge badge-warn">{c.severity_label}</span>
                </div>
                <div className="muted">
                  Risk: {c.risk_score} | Alerts: {c.alert_count} | ATT&CK:{" "}
                  {c.mitre_techniques.join(", ") || "none"}
                </div>
              </div>
            ))}
          </div>

          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <h3>Evidence-Grounded Investigation</h3>
              {selectedCaseId && (
                <button
                  className="primary"
                  onClick={async () => {
                    const rep = await sentinelApi.investigateCase(token, selectedCaseId);
                    setReport(rep);
                    await refreshAll(token);
                  }}
                >
                  Run 8-Agent Investigation
                </button>
              )}
            </div>
            {!report ? (
              <p className="muted">Run investigation on the selected case to view verified findings.</p>
            ) : (
              <div>
                <p>{report.executive_summary}</p>
                <p className="muted">
                  Verified claims: {report.verified_claim_count} | Rejected unsupported:{" "}
                  {report.rejected_claim_count} | Human escalation:{" "}
                  {report.escalated_to_human ? "YES" : "NO"}
                </p>
                <h4>Verified Conclusions</h4>
                {report.conclusions.map((con, idx) => (
                  <div key={idx} className="list-item">
                    <div>
                      <strong>{con.finding}</strong>{" "}
                      <span className="badge badge-ok">{con.verification_status}</span>
                    </div>
                    <div className="muted">
                      Confidence: {con.confidence} | Evidence IDs: {con.supporting_evidence_ids.length}
                    </div>
                  </div>
                ))}
                <h4>Reconstructed Timeline ({report.timeline.length})</h4>
                {report.timeline.slice(0, 6).map((t) => (
                  <div key={t.event_id} className="muted" style={{ marginBottom: 4 }}>
                    [{t.timestamp}] <strong>{t.event_type}</strong> — {t.summary}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === "graph" && (
        <div className="card">
          <h3>Cybersecurity Knowledge Graph (Selected Case)</h3>
          <AttackGraphCanvas graph={graph} />
        </div>
      )}

      {activeTab === "ml" && <MLTab token={token} onError={setError} />}

      {activeTab === "predictive" && (
        <div className="card">
          <h3>Predictive Threat Intelligence (Forecasts & Uncertainty Intervals)</h3>
          <p className="muted">Evaluated events: {predictive?.evaluated_events ?? 0}</p>
          <table>
            <thead>
              <tr>
                <th>Entity</th>
                <th>Classification</th>
                <th>Predicted Risk</th>
                <th>95% CI</th>
                <th>Trend</th>
              </tr>
            </thead>
            <tbody>
              {(predictive?.elevated_entities ?? []).map((item) => (
                <tr key={`${item.entity_type}:${item.entity_key}`}>
                  <td>
                    {item.entity_type}:{item.entity_key}
                  </td>
                  <td>
                    <span className="badge badge-info">{item.classification}</span>
                  </td>
                  <td>{item.predicted_risk_score}</td>
                  <td>
                    [{item.ci_low}, {item.ci_high}]
                  </td>
                  <td>{item.trend}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "twin" && (
        <div className="split-grid">
          <div className="card">
            <h3>Digital Twin What-If Containment Simulator</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              <select value={twinAction} onChange={(e) => setTwinAction(e.target.value)}>
                <option value="isolate_host">isolate_host</option>
                <option value="block_ip">block_ip</option>
                <option value="disable_user">disable_user</option>
                <option value="create_ticket">create_ticket</option>
              </select>
              <input value={twinTarget} onChange={(e) => setTwinTarget(e.target.value)} />
              <button
                className="primary"
                onClick={async () => {
                  const res = await sentinelApi.simulateTwin(token, twinAction, twinTarget);
                  setTwinResult(res);
                }}
              >
                Simulate Impact
              </button>
              {selectedCaseId && (
                <button
                  onClick={async () => {
                    await sentinelApi.evaluatePolicy(token, selectedCaseId, twinAction, twinTarget);
                    await refreshAll(token);
                  }}
                >
                  Submit to Policy Gate
                </button>
              )}
            </div>
            {twinResult && (
              <div className="list-item">
                <div>
                  <strong>Operational Impact Score: {twinResult.operational_impact_score}/100</strong>
                </div>
                <div className="muted">
                  Affected services: {twinResult.affected_services.join(", ") || "none"}
                </div>
                <div className="muted">
                  Alternatives: {twinResult.lower_impact_alternatives.join("; ") || "none"}
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <h3>Policy & Human Approval Queue</h3>
            {approvals.map((ap) => (
              <div key={ap.approval_id} className="list-item">
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>
                    {ap.action_type} -&gt; {ap.target}
                  </strong>
                  <span className="badge badge-warn">{ap.approval_status}</span>
                </div>
                <div className="muted">
                  Policy: {ap.policy_decision} | Twin Impact: {ap.operational_impact_score}
                </div>
                <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                  {ap.approval_status === "pending" && (
                    <>
                      <button
                        onClick={async () => {
                          await sentinelApi.decideApproval(token, ap.approval_id, true);
                          await refreshAll(token);
                        }}
                      >
                        Approve
                      </button>
                      <button
                        onClick={async () => {
                          await sentinelApi.decideApproval(token, ap.approval_id, false);
                          await refreshAll(token);
                        }}
                      >
                        Reject
                      </button>
                    </>
                  )}
                  {ap.approval_status === "approved" && (
                    <button
                      className="primary"
                      onClick={async () => {
                        await sentinelApi.executeSoar(token, ap.approval_id);
                        await refreshAll(token);
                      }}
                    >
                      Execute (Dry-Run)
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === "blockchain" && (
        <BlockchainTab
          token={token}
          anchors={anchors}
          auditValid={auditValid}
          onRefresh={() => refreshAll(token)}
          onError={setError}
        />
      )}

      {activeTab === "posture" && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <h3>NIST CSF 2.0 / AI RMF & Continuous ATT&CK Validation</h3>
            <button
              className="primary"
              onClick={async () => {
                setValidation(await sentinelApi.runValidation(token));
              }}
            >
              Run Validation Replay
            </button>
          </div>
          {validation && (
            <div className="list-item" style={{ marginTop: 12 }}>
              <strong>
                Validation Passed: {validation.scenarios_passed}/{validation.scenarios_run} (ATT&CK
                Coverage: {(validation.coverage_ratio * 100).toFixed(0)}%)
              </strong>
              <div className="muted">
                Covered: {validation.covered_techniques.join(", ")} | Gaps:{" "}
                {validation.detection_gaps.join(", ") || "none"}
              </div>
            </div>
          )}
          <table>
            <thead>
              <tr>
                <th>Framework</th>
                <th>Function</th>
                <th>Score</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {(posture?.dimensions ?? []).map((d) => (
                <tr key={`${d.framework}:${d.function_name}`}>
                  <td>{d.framework}</td>
                  <td>{d.function_name}</td>
                  <td>{d.score}</td>
                  <td className="muted">{d.evidence_summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
