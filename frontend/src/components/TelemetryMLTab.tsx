import { useEffect, useState } from "react";
import {
  DriftReport,
  ImprovementReport,
  MLScoreItem,
  QuarantinedItem,
  SigmaRuleItem,
  sentinelApi,
} from "../api";

interface TelemetryMLTabProps {
  token: string;
  rules: SigmaRuleItem[];
  mlModels: Array<{
    model_id: string;
    model_name: string;
    version: number;
    threshold: number;
    metrics: Record<string, number>;
    status: string;
  }>;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

const SAMPLE_ZEEK = `#separator \\x09
#unset_field\t-
#path\tdns
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery
1765792800.0\tC991\t10.10.1.24\t53100\t8.8.8.8\t53\tudp\ttelemetry-sync.example.invalid`;

const SAMPLE_CSV = `Timestamp,Src IP,Dst IP,Src Port,Dst Port,Protocol,Label
2026-12-15T10:15:00Z,203.0.113.88,10.10.2.15,54100,22,TCP,port_scan
2026-12-15T10:15:02Z,203.0.113.88,10.10.2.15,54101,445,TCP,port_scan`;

export function TelemetryMLTab({
  token,
  rules,
  mlModels,
  onRefresh,
  onError,
}: TelemetryMLTabProps) {
  const [format, setFormat] = useState<"zeek" | "csv" | "json">("zeek");
  const [payloadText, setPayloadText] = useState<string>(SAMPLE_ZEEK);
  const [uploadMsg, setUploadMsg] = useState<string>("");

  const [quarantined, setQuarantined] = useState<QuarantinedItem[]>([]);
  const [improvement, setImprovement] = useState<ImprovementReport | null>(null);
  const [scores, setScores] = useState<MLScoreItem[]>([]);
  const [drift, setDrift] = useState<DriftReport | null>(null);

  useEffect(() => {
    if (!token) return;
    Promise.all([
      sentinelApi.getQuarantine(token),
      sentinelApi.getImprovementReport(token),
    ])
      .then(([q, imp]) => {
        setQuarantined(q);
        setImprovement(imp);
      })
      .catch((e) => onError(String(e)));
  }, [token]);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Telemetry Ingestion, Quarantine &amp; Explainable ML:</strong> Logs from Zeek, CSV,
        or JSON are normalized to the <strong>OCSF standard</strong>. Broken or prompt-injected inputs
        are quarantined safely. Our ML engine combines <strong>RandomForest + IsolationForest</strong>{" "}
        with <strong>SHAP feature bars</strong> so you see <em>why</em> an event was flagged.
      </div>

      {/* Upload + Quarantine */}
      <div className="grid-2">
        <div className="card">
          <h3>Multi-Format Telemetry Ingestion (Zeek / CSV / JSON)</h3>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
            <select
              value={format}
              onChange={(e) => {
                const f = e.target.value as "zeek" | "csv" | "json";
                setFormat(f);
                if (f === "zeek") setPayloadText(SAMPLE_ZEEK);
                if (f === "csv") setPayloadText(SAMPLE_CSV);
              }}
            >
              <option value="zeek">Zeek TSV/JSON</option>
              <option value="csv">Flow CSV (CIC-IDS/UNSW)</option>
              <option value="json">JSON / NDJSON</option>
            </select>
            <button
              className="sm"
              onClick={() => {
                setFormat("zeek");
                setPayloadText(SAMPLE_ZEEK);
              }}
            >
              Load Zeek Sample
            </button>
            <button
              className="sm"
              onClick={() => {
                setFormat("csv");
                setPayloadText(SAMPLE_CSV);
              }}
            >
              Load CSV Sample
            </button>
          </div>
          <textarea
            rows={5}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            style={{ width: "100%", fontFamily: "monospace", fontSize: "0.78rem" }}
          />
          <div style={{ display: "flex", gap: 8, marginTop: 10, alignItems: "center" }}>
            <button
              className="primary"
              onClick={async () => {
                try {
                  onError("");
                  const res = await sentinelApi.uploadTelemetry(
                    token,
                    format,
                    payloadText,
                    `${format}_console_upload`
                  );
                  setUploadMsg(
                    `Accepted=${res.ingest.accepted}, Deduplicated=${res.ingest.deduplicated}, Quarantined=${res.ingest.quarantined}`
                  );
                  setQuarantined(await sentinelApi.getQuarantine(token));
                  await onRefresh();
                } catch (err) {
                  onError(err instanceof Error ? err.message : "Upload failed");
                }
              }}
            >
              Ingest &amp; Run Detection
            </button>
            {uploadMsg && <span className="badge badge-ok">{uploadMsg}</span>}
          </div>
        </div>

        <div className="card">
          <h3>Quarantined Payloads ({quarantined.length})</h3>
          <p className="muted">
            Malformed or untrusted telemetry is never silently dropped or allowed to crash the SIEM.
          </p>
          {quarantined.length === 0 ? (
            <p className="muted">Zero quarantined events currently stored.</p>
          ) : (
            quarantined.slice(0, 4).map((q) => (
              <div key={q.quarantine_id} className="list-item">
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{q.source}</strong>
                  <span className="badge badge-danger">{q.reason}</span>
                </div>
                <div className="mono muted" style={{ marginTop: 4 }}>
                  {q.error_details.slice(0, 140)}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Explainable ML + SHAP + PSI Drift */}
      <div className="card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div>
            <h3>Explainable ML Intelligence (RandomForest + IsolationForest + SHAP)</h3>
            <p className="muted" style={{ margin: 0 }}>
              Active models: {mlModels.length} | Uses grouped time-splits to prevent dataset leakage.
            </p>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              className="primary"
              onClick={async () => {
                try {
                  onError("");
                  await sentinelApi.trainML(token);
                  await onRefresh();
                } catch (err) {
                  onError(err instanceof Error ? err.message : "ML training requires >=10 mixed events");
                }
              }}
            >
              1. Train Model
            </button>
            <button
              disabled={mlModels.length === 0}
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
                  onError(err instanceof Error ? err.message : "ML scoring failed");
                }
              }}
            >
              2. Score Events &amp; Check Drift
            </button>
          </div>
        </div>

        {mlModels.length > 0 && (
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 12 }}>
            {mlModels.slice(0, 2).map((m) => (
              <div key={m.model_id} className="list-item" style={{ marginBottom: 0, flex: "1 1 260px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>
                    {m.model_name} v{m.version}
                  </strong>
                  <span className="badge badge-ok">{m.status}</span>
                </div>
                <div className="mono muted" style={{ marginTop: 4 }}>
                  F1={m.metrics.f1?.toFixed(2)} | PR-AUC={m.metrics.pr_auc?.toFixed(2)} | Thr=
                  {m.threshold}
                </div>
              </div>
            ))}
          </div>
        )}

        {drift && (
          <div className="list-item">
            <strong>Feature Drift Monitor (PSI):</strong>{" "}
            <span className={`badge ${drift.drift_detected ? "badge-warn" : "badge-ok"}`}>
              {drift.drift_detected ? "DRIFT DETECTED" : "STABLE"}
            </span>{" "}
            <span className="muted">
              Max PSI: {drift.overall_max_psi} across {drift.evaluated_samples} samples
            </span>
          </div>
        )}

        {scores.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Event</th>
                <th>Probability</th>
                <th>Anomaly</th>
                <th>Risk Score</th>
                <th>Top SHAP Drivers</th>
              </tr>
            </thead>
            <tbody>
              {scores.slice(0, 8).map((s) => (
                <tr key={s.event_id}>
                  <td className="mono">{s.event_id.slice(0, 10)}…</td>
                  <td>{(s.attack_probability * 100).toFixed(0)}%</td>
                  <td>{(s.anomaly_score * 100).toFixed(0)}%</td>
                  <td>
                    <span className={`badge ${s.predicted_malicious ? "badge-danger" : "badge-ok"}`}>
                      {s.combined_risk_score}
                    </span>
                  </td>
                  <td>
                    {s.top_attributions.map((a) => (
                      <span key={a.feature} className="badge badge-info" style={{ marginRight: 6 }}>
                        {a.feature}: {a.shap_contribution >= 0 ? "+" : ""}
                        {a.shap_contribution}
                      </span>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Sigma Rules & Self-Improvement */}
      <div className="grid-2">
        <div className="card">
          <h3>Sigma Detection Rules ({rules.length})</h3>
          {rules.map((r) => (
            <div key={r.rule_id} className="list-item">
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <strong>{r.title}</strong>
                <span className="badge badge-warn">{r.level}</span>
              </div>
              <div className="muted" style={{ marginTop: 4 }}>
                {r.description} | ATT&amp;CK: {r.mitre_techniques.join(", ") || "none"}
              </div>
            </div>
          ))}
        </div>

        <div className="card">
          <h3>Self-Improving Detection Proposals</h3>
          <p className="muted">
            Candidate rule improvements are tested on historical events and always require human
            sign-off (`pending_approval`).
          </p>
          {(improvement?.candidate_proposals ?? []).length === 0 ? (
            <p className="muted">
              No noisy rules flagged yet. Mark a false positive on an alert to generate a candidate
              refinement.
            </p>
          ) : (
            improvement?.candidate_proposals.map((p, idx) => (
              <div key={idx} className="list-item">
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>Rule {p.target_rule_id}</strong>
                  <span className="badge badge-warn">{p.candidate_status}</span>
                </div>
                <div className="muted" style={{ marginTop: 4 }}>
                  {p.proposal_summary} (FP reduction: {p.false_positive_reduction})
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
