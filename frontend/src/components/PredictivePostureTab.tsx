import { useState } from "react";
import {
  PostureAssessment,
  PredictiveBacktest,
  PredictiveRiskReport,
  ValidationReport,
  sentinelApi,
} from "../api";

interface PredictivePostureTabProps {
  token: string;
  predictive: PredictiveRiskReport | null;
  posture: PostureAssessment | null;
  onError: (msg: string) => void;
}

export function PredictivePostureTab({
  token,
  predictive,
  posture,
  onError,
}: PredictivePostureTabProps) {
  const [backtest, setBacktest] = useState<PredictiveBacktest | null>(null);
  const [validation, setValidation] = useState<ValidationReport | null>(null);
  const [execReport, setExecReport] = useState<string>("");

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Predictive Risk &amp; Honest Posture Assessment:</strong> Unlike systems that claim
        to predict attacks with 100% certainty, SENTINEL-X outputs{" "}
        <strong>95% uncertainty intervals</strong>, separates{" "}
        <em>observed threats</em> from <em>statistical forecasts</em>, tests detection gaps via{" "}
        <strong>continuous ATT&amp;CK replay</strong>, and scores readiness against{" "}
        <strong>NIST CSF 2.0 &amp; NIST AI RMF</strong>.
      </div>

      {/* Predictive Risk Table */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <div>
            <h3>Predictive Threat Intelligence ({predictive?.evaluated_events ?? 0} events)</h3>
            <p className="muted" style={{ margin: 0 }}>
              Emerging patterns: {predictive?.emerging_patterns.join(" | ") || "none yet"}
            </p>
          </div>
          <button
            className="sm"
            onClick={async () => {
              try {
                onError("");
                setBacktest(await sentinelApi.getPredictiveBacktest(token));
              } catch (err) {
                onError(err instanceof Error ? err.message : "Backtest failed");
              }
            }}
          >
            Run Holdout Calibration Backtest
          </button>
        </div>

        {backtest && (
          <div className="list-item" style={{ marginTop: 12 }}>
            <strong>Holdout Backtest ({backtest.holdout_samples} samples):</strong> Model Brier{" "}
            <span className="badge badge-ok">{backtest.model_brier_score}</span> vs Naive Baseline{" "}
            <span className="badge badge-info">{backtest.baseline_brier_score}</span> | F1:{" "}
            {backtest.model_f1} vs {backtest.baseline_f1}
          </div>
        )}

        <table style={{ marginTop: 10 }}>
          <thead>
            <tr>
              <th>Entity</th>
              <th>Evidence Tier</th>
              <th>Risk &amp; 95% Uncertainty Interval</th>
              <th>Trend</th>
              <th>Reasons &amp; Exposed Paths</th>
            </tr>
          </thead>
          <tbody>
            {(predictive?.elevated_entities ?? []).map((item) => (
              <tr key={`${item.entity_type}:${item.entity_key}`}>
                <td>
                  <strong>
                    {item.entity_type}:{item.entity_key}
                  </strong>
                </td>
                <td>
                  <span
                    className={`badge ${
                      item.classification === "observed_threat" ? "badge-danger" : "badge-info"
                    }`}
                  >
                    {item.classification}
                  </span>
                </td>
                <td style={{ minWidth: 210 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.8rem" }}>
                    <strong>{item.predicted_risk_score}/100</strong>
                    <span className="muted">
                      [{item.ci_low} – {item.ci_high}]
                    </span>
                  </div>
                  <div className="bar-track" style={{ marginTop: 4 }}>
                    <div
                      className="bar-fill"
                      style={{
                        width: `${item.predicted_risk_score}%`,
                        background:
                          item.predicted_risk_score >= 70 ? "#fb7185" : "#38bdf8",
                      }}
                    />
                  </div>
                </td>
                <td>{item.trend}</td>
                <td className="muted">
                  {item.reasons.join(" ")}
                  {item.exposed_attack_paths.length > 0 && (
                    <div className="mono">Paths: {item.exposed_attack_paths.join(", ")}</div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Continuous Validation & Posture */}
      <div className="grid-2">
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <h3>Continuous Security Validation</h3>
            <button
              className="primary sm"
              onClick={async () => {
                try {
                  onError("");
                  setValidation(await sentinelApi.runValidation(token));
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Validation failed");
                }
              }}
            >
              Replay Attack Scenarios
            </button>
          </div>
          {!validation ? (
            <p className="muted">
              Click <strong>Replay Attack Scenarios</strong> to test whether active Sigma rules
              detect port scans, brute force, C2 beacons, canary access, and prompt injections.
            </p>
          ) : (
            <div style={{ marginTop: 10 }}>
              <div className="list-item">
                <strong>
                  Passed: {validation.scenarios_passed}/{validation.scenarios_run} | MITRE ATT&amp;CK
                  Coverage: {(validation.coverage_ratio * 100).toFixed(0)}%
                </strong>
                <div className="muted" style={{ marginTop: 4 }}>
                  Covered: {validation.covered_techniques.join(", ")} | Gaps:{" "}
                  {validation.detection_gaps.join(", ") || "None"}
                </div>
              </div>
              {validation.scenario_results.map((sc) => (
                <div key={sc.scenario_name} className="list-item">
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <strong>{sc.scenario_name}</strong>
                    <span className={`badge ${sc.passed ? "badge-ok" : "badge-danger"}`}>
                      {sc.passed ? "PASS" : "GAP"}
                    </span>
                  </div>
                  <div className="mono muted">
                    Techniques: {sc.detected_techniques.join(", ")} | Rules:{" "}
                    {sc.matched_rules.join(", ")}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <h3>NIST CSF 2.0 &amp; AI RMF Posture</h3>
            <button
              className="sm"
              onClick={async () => {
                const rep = await sentinelApi.getExecutiveReport(token);
                setExecReport(rep.markdown_summary);
              }}
            >
              Export Executive Report
            </button>
          </div>
          {execReport && (
            <pre
              className="list-item mono"
              style={{ whiteSpace: "pre-wrap", marginTop: 10 }}
            >
              {execReport}
            </pre>
          )}
          <div style={{ display: "grid", gap: 8, marginTop: 10 }}>
            {(posture?.dimensions ?? []).map((d) => (
              <div key={`${d.framework}:${d.function_name}`}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem" }}>
                  <span>
                    <strong>{d.framework}</strong> — {d.function_name}
                  </span>
                  <strong>{d.score}/100</strong>
                </div>
                <div className="bar-track" style={{ marginTop: 3 }}>
                  <div
                    className="bar-fill"
                    style={{ width: `${d.score}%`, background: "#34d399" }}
                  />
                </div>
                <div className="muted" style={{ fontSize: "0.75rem" }}>
                  {d.evidence_summary}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
