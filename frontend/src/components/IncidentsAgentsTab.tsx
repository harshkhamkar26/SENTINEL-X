import { useEffect, useState } from "react";
import {
  AlertItem,
  CaseEvidenceItem,
  CaseItem,
  InvestigationReport,
  sentinelApi,
} from "../api";

interface IncidentsAgentsTabProps {
  token: string;
  cases: CaseItem[];
  alerts: AlertItem[];
  selectedCaseId: string;
  onSelectCase: (id: string) => void;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

const AGENT_PLAIN_ROLES: Record<string, string> = {
  triage_agent: "Filters noise & decides if full investigation is needed",
  threat_intel_agent: "Checks IOCs & MITRE ATT&CK (separates verified vs unverified)",
  behaviour_analysis_agent: "Spots suspicious multi-step sequences vs baseline",
  investigation_agent: "Builds timeline, queries Knowledge Graph & H1/H2 hypotheses",
  risk_assessment_agent: "Computes explainable 7-factor business & cyber risk score",
  evidence_verification_agent: "Deterministic Gate: rejects AI claims lacking real event IDs",
  response_planning_agent: "Proposes safe containment + rollback plans (never auto-runs)",
  detection_improvement_agent: "Identifies rule gaps & false-positive tuning candidates",
};

export function IncidentsAgentsTab({
  token,
  cases,
  alerts,
  selectedCaseId,
  onSelectCase,
  onRefresh,
  onError,
}: IncidentsAgentsTabProps) {
  const [reports, setReports] = useState<InvestigationReport[]>([]);
  const [evidence, setEvidence] = useState<CaseEvidenceItem[]>([]);
  const [running, setRunning] = useState<boolean>(false);

  const selectedCase = cases.find((c) => c.case_id === selectedCaseId) || null;
  const activeReport = reports[0] ?? null;
  const caseAlerts = alerts.filter((a) => a.case_id === selectedCaseId);

  useEffect(() => {
    if (!token || !selectedCaseId) return;
    Promise.all([
      sentinelApi.getInvestigations(token, selectedCaseId),
      sentinelApi.getCaseEvidence(token, selectedCaseId),
    ])
      .then(([reps, evs]) => {
        setReports(reps);
        setEvidence(evs);
      })
      .catch((e) => onError(String(e)));
  }, [token, selectedCaseId]);

  const riskFactors = activeReport
    ? [
        ["Threat Severity (22%)", Number(activeReport.risk_breakdown.threat_severity ?? 0)],
        ["Asset Criticality (18%)", Number(activeReport.risk_breakdown.asset_criticality ?? 0)],
        ["Event Confidence (15%)", Number(activeReport.risk_breakdown.event_confidence ?? 0)],
        ["Behavioural Anomaly (13%)", Number(activeReport.risk_breakdown.behavioural_anomaly ?? 0)],
        ["Exposure Surface (12%)", Number(activeReport.risk_breakdown.exposure ?? 0)],
        ["Historical Context (10%)", Number(activeReport.risk_breakdown.historical_context ?? 0)],
        ["Business Impact (10%)", Number(activeReport.risk_breakdown.business_impact ?? 0)],
      ]
    : [];

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Evidence-First Multi-Agent Investigation:</strong> Instead of trusting a single
        chatbot, 8 specialized agents collaborate under a deterministic router. Every conclusion
        passes through the <strong>Evidence Verification Agent</strong>, which checks real{" "}
        <span className="mono">event_id</span>s and timestamps and rejects ungrounded claims.
      </div>

      <div className="split-grid">
        {/* Left: Case Queue */}
        <div className="card" style={{ maxHeight: 760, overflowY: "auto" }}>
          <h3>Correlated Cases ({cases.length})</h3>
          {cases.length === 0 && (
            <p className="muted">No correlated cases yet. Seed demo telemetry from Command Center.</p>
          )}
          {cases.map((c) => (
            <div
              key={c.case_id}
              className={`list-item clickable ${c.case_id === selectedCaseId ? "selected" : ""}`}
              onClick={() => onSelectCase(c.case_id)}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <strong>{c.title}</strong>
                <span
                  className={`badge ${
                    c.severity_label === "critical" || c.severity_label === "high"
                      ? "badge-danger"
                      : "badge-warn"
                  }`}
                >
                  {c.severity_label}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 4 }}>
                Status: <strong>{c.status}</strong> | Risk: {c.risk_score}/100 | Alerts:{" "}
                {c.alert_count}
              </div>
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginTop: 6 }}>
                {c.mitre_techniques.map((t) => (
                  <span key={t} className="badge badge-purple">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>

        {/* Right: Detailed Investigation */}
        <div style={{ display: "grid", gap: 16 }}>
          {selectedCase && (
            <div className="card">
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 10,
                }}
              >
                <div>
                  <h3 style={{ marginBottom: 4 }}>{selectedCase.title}</h3>
                  <p className="muted" style={{ margin: 0 }}>
                    {selectedCase.summary}
                  </p>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <select
                    value={selectedCase.status}
                    onChange={async (e) => {
                      await sentinelApi.patchCaseStatus(token, selectedCase.case_id, e.target.value);
                      await onRefresh();
                    }}
                  >
                    <option value="open">open</option>
                    <option value="investigating">investigating</option>
                    <option value="contained">contained</option>
                    <option value="closed">closed</option>
                    <option value="false_positive">false_positive</option>
                  </select>
                  <button
                    className="primary"
                    disabled={running}
                    onClick={async () => {
                      try {
                        setRunning(true);
                        onError("");
                        const rep = await sentinelApi.investigateCase(token, selectedCase.case_id);
                        setReports([rep, ...reports]);
                        await onRefresh();
                      } catch (err) {
                        onError(err instanceof Error ? err.message : "Investigation failed");
                      } finally {
                        setRunning(false);
                      }
                    }}
                  >
                    {running ? "Running 8 Agents..." : "Run 8-Agent Investigation"}
                  </button>
                </div>
              </div>
            </div>
          )}

          {activeReport && (
            <>
              {/* Plain-English Summary + 7-Factor Explainable Risk Breakdown */}
              <div className="grid-2">
                <div className="card">
                  <h4>Plain-English Investigation Summary</h4>
                  <p style={{ lineHeight: 1.5 }}>{activeReport.executive_summary}</p>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <span className="badge badge-ok">
                      Verified Claims: {activeReport.verified_claim_count}
                    </span>
                    <span
                      className={`badge ${
                        activeReport.rejected_claim_count > 0 ? "badge-danger" : "badge-info"
                      }`}
                    >
                      Rejected Unsupported: {activeReport.rejected_claim_count}
                    </span>
                    <span
                      className={`badge ${
                        activeReport.escalated_to_human ? "badge-warn" : "badge-ok"
                      }`}
                    >
                      Human Escalation: {activeReport.escalated_to_human ? "REQUIRED" : "NO"}
                    </span>
                  </div>
                  <h4 style={{ marginTop: 14 }}>Competing Hypotheses (Why &amp; Alternatives)</h4>
                  {activeReport.hypotheses.map((h) => (
                    <div key={h.hypothesis_id} className="list-item">
                      <div style={{ display: "flex", justifyContent: "space-between" }}>
                        <strong>{h.hypothesis_id}</strong>
                        <span className="badge badge-info">
                          {(h.likelihood * 100).toFixed(0)}% likelihood
                        </span>
                      </div>
                      <div className="muted" style={{ marginTop: 4 }}>
                        {h.statement}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="card">
                  <h4>Explainable SOC Risk Score: {activeReport.risk_score}/100</h4>
                  <p className="muted">
                    Transparent weighted breakdown (no opaque black-box score):
                  </p>
                  <div style={{ display: "grid", gap: 10 }}>
                    {riskFactors.map(([label, val]) => {
                      const num = Number(val);
                      const color =
                        num >= 75 ? "#fb7185" : num >= 50 ? "#fbbf24" : "#38bdf8";
                      return (
                        <div key={String(label)}>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem", marginBottom: 4 }}>
                            <span>{label}</span>
                            <strong>{num}/100</strong>
                          </div>
                          <div className="bar-track">
                            <div
                              className="bar-fill"
                              style={{ width: `${Math.min(100, num)}%`, background: color }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* 8-Agent Execution Pipeline */}
              <div className="card">
                <h4>8-Agent Investigation Pipeline Trace</h4>
                <div className="pipeline-grid">
                  {activeReport.agent_runs.map((run) => (
                    <div key={run.run_id} className="step-card">
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                          <strong>{run.agent_name.replace(/_agent$/, "").replace(/_/g, " ")}</strong>
                          <span
                            className={`badge ${
                              run.execution_state === "completed" ? "badge-ok" : "badge-danger"
                            }`}
                          >
                            {run.execution_state}
                          </span>
                        </div>
                        <p className="muted" style={{ margin: "6px 0" }}>
                          {AGENT_PLAIN_ROLES[run.agent_name] ?? "Specialized SOC agent"}
                        </p>
                      </div>
                      <div className="mono muted">
                        conf={(run.confidence * 100).toFixed(0)}% | {run.duration_ms}ms
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Evidence-Verified Conclusions */}
              <div className="card">
                <h4>Evidence-Grounded Conclusions</h4>
                {activeReport.conclusions.map((con, idx) => (
                  <div key={idx} className="list-item">
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong>{con.finding}</strong>
                      <span
                        className={`badge ${
                          con.verification_status === "verified" ? "badge-ok" : "badge-danger"
                        }`}
                      >
                        {con.verification_status}
                      </span>
                    </div>
                    <p className="muted" style={{ margin: "6px 0" }}>
                      {con.explanation}
                    </p>
                    <div className="mono muted">
                      Cited Event IDs: {con.supporting_evidence_ids.join(", ") || "NONE"}
                    </div>
                    <div className="muted" style={{ marginTop: 4 }}>
                      Next step: <strong>{con.recommended_next_step}</strong>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* Alert Feedback & Provenance Table */}
          <div className="grid-2">
            <div className="card">
              <h4>Alerts in Case &amp; Analyst Feedback</h4>
              <p className="muted">
                Feedback teaches the Self-Improving Detection Engine which rules produce false
                alarms.
              </p>
              {caseAlerts.map((a) => (
                <div key={a.alert_id} className="list-item">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <strong>{a.title}</strong>
                    <span className="badge badge-info">{a.status}</span>
                  </div>
                  <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                    <button
                      className="sm"
                      onClick={async () => {
                        await sentinelApi.submitFeedback(token, a.alert_id, "true_positive");
                        await onRefresh();
                      }}
                    >
                      Confirm True Threat
                    </button>
                    <button
                      className="sm danger"
                      onClick={async () => {
                        await sentinelApi.submitFeedback(token, a.alert_id, "false_positive");
                        await onRefresh();
                      }}
                    >
                      Mark False Positive
                    </button>
                  </div>
                </div>
              ))}
            </div>

            <div className="card">
              <h4>Provenance-Linked Raw Evidence ({evidence.length})</h4>
              {evidence.slice(0, 6).map((ev) => (
                <div key={ev.evidence_id} className="list-item">
                  <strong>{ev.summary}</strong>
                  <div className="mono muted" style={{ marginTop: 4 }}>
                    event_id={ev.event_id} | det_id={ev.detection_id}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
