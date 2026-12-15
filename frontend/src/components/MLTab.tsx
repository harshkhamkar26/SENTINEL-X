import { useState } from "react";
import { DriftReport, MLScoreItem, sentinelApi } from "../api";

interface MLTabProps {
  token: string;
  onError: (msg: string) => void;
}

export function MLTab({ token, onError }: MLTabProps) {
  const [trainMsg, setTrainMsg] = useState<string>("");
  const [scores, setScores] = useState<MLScoreItem[]>([]);
  const [drift, setDrift] = useState<DriftReport | null>(null);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <div>
            <h3>Explainable ML & Anomaly Detection (RandomForest + IsolationForest + SHAP)</h3>
            <p className="muted">
              Grouped time-split training prevents leakage; SHAP explains top contributing features.
            </p>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <button
              className="primary"
              onClick={async () => {
                try {
                  onError("");
                  const res = await sentinelApi.trainML(token);
                  setTrainMsg(
                    `Trained v${res.version} (F1=${res.metrics.f1?.toFixed(2)}, PR-AUC=${res.metrics.pr_auc?.toFixed(2)})`
                  );
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Training failed");
                }
              }}
            >
              Train Model
            </button>
            <button
              onClick={async () => {
                try {
                  onError("");
                  const [sc, dr] = await Promise.all([
                    sentinelApi.scoreML(token),
                    sentinelApi.getDrift(token),
                  ]);
                  setScores(sc);
                  setDrift(dr);
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Scoring failed");
                }
              }}
            >
              Score & Check Drift
            </button>
          </div>
        </div>
        {trainMsg && <p className="badge badge-ok">{trainMsg}</p>}
        {drift && (
          <p className="muted">
            Drift status:{" "}
            <span className={`badge ${drift.drift_detected ? "badge-warn" : "badge-ok"}`}>
              {drift.drift_detected ? "DRIFT DETECTED" : "STABLE"}
            </span>{" "}
            (Max PSI: {drift.overall_max_psi}, Samples: {drift.evaluated_samples})
          </p>
        )}
        {scores.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Event ID</th>
                <th>Attack Prob</th>
                <th>Anomaly</th>
                <th>Risk Score</th>
                <th>Top SHAP Drivers</th>
              </tr>
            </thead>
            <tbody>
              {scores.slice(0, 12).map((s) => (
                <tr key={s.event_id}>
                  <td className="muted">{s.event_id.slice(0, 12)}...</td>
                  <td>{s.attack_probability}</td>
                  <td>{s.anomaly_score}</td>
                  <td>
                    <span className={`badge ${s.predicted_malicious ? "badge-danger" : "badge-ok"}`}>
                      {s.combined_risk_score}
                    </span>
                  </td>
                  <td className="muted">
                    {s.top_attributions
                      .map((a) => `${a.feature} (${a.shap_contribution >= 0 ? "+" : ""}${a.shap_contribution})`)
                      .join(", ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
