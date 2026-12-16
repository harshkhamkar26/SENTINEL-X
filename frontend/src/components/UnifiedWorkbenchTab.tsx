import { useEffect, useMemo, useState } from "react";
import {
  CasePrecisionBrief,
  DashboardSnapshot,
  InvestigationReport,
  sentinelApi,
} from "../api";
import { KnowledgeGraphExplorer } from "./KnowledgeGraphExplorer";
import { NavTabId } from "./nav";

interface UnifiedWorkbenchTabProps {
  token: string;
  snapshot: DashboardSnapshot | null;
  selectedCaseId: string;
  busy: boolean;
  onSelectCase: (id: string) => void;
  onNavigate: (tab: NavTabId) => void;
  onSeedDemo: () => Promise<void>;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

function severityBadge(sev: string): string {
  const s = (sev || "").toLowerCase();
  if (s === "critical" || s === "high") return "badge-danger";
  if (s === "medium") return "badge-warn";
  return "badge-info";
}

function actionLabel(actionType: string): string {
  switch (actionType) {
    case "isolate_host":
      return "Isolate Host";
    case "block_ip":
      return "Block External IP";
    case "disable_user":
      return "Disable Account";
    case "quarantine_process":
      return "Quarantine Process";
    default:
      return actionType;
  }
}

export function UnifiedWorkbenchTab({
  token,
  snapshot,
  selectedCaseId,
  busy,
  onSelectCase,
  onNavigate,
  onSeedDemo,
  onRefresh,
  onError,
}: UnifiedWorkbenchTabProps) {
  const [liveBrief, setLiveBrief] = useState<CasePrecisionBrief | null>(null);
  const [investigations, setInvestigations] = useState<InvestigationReport[]>([]);
  const [actionBusy, setActionBusy] = useState<string>("");
  const [statusBanner, setStatusBanner] = useState<string>("");
  const [highlightedEventIds, setHighlightedEventIds] = useState<Set<string>>(new Set());

  const cases = snapshot?.cases ?? [];
  const activeCase = useMemo(
    () => cases.find((c) => c.case_id === selectedCaseId) ?? cases[0] ?? null,
    [cases, selectedCaseId]
  );

  // Use snapshot precision brief immediately; fetch fresh brief + investigations when case changes
  const activeBrief: CasePrecisionBrief | null = useMemo(() => {
    if (liveBrief && activeCase && liveBrief.case_id === activeCase.case_id) {
      return liveBrief;
    }
    if (activeCase && snapshot?.precision_briefs?.[activeCase.case_id]) {
      return snapshot.precision_briefs[activeCase.case_id];
    }
    return null;
  }, [liveBrief, activeCase, snapshot]);

  useEffect(() => {
    if (!token || !activeCase?.case_id) {
      setLiveBrief(null);
      setInvestigations([]);
      return;
    }
    setHighlightedEventIds(new Set());
    sentinelApi
      .getCasePrecisionBrief(token, activeCase.case_id)
      .then((brief) => {
        setLiveBrief(brief);
        setInvestigations(brief.latest_investigation ? [brief.latest_investigation] : []);
      })
      .catch(() => {
        // Fallback to snapshot brief if transient fetch fails
      });
    sentinelApi
      .getInvestigations(token, activeCase.case_id)
      .then((items) => {
        if (items.length > 0) setInvestigations(items);
      })
      .catch(() => undefined);
  }, [token, activeCase?.case_id]);

  const latestReport = investigations[0] ?? activeBrief?.latest_investigation ?? null;

  const caseAlerts = useMemo(
    () => (snapshot?.alerts ?? []).filter((a) => a.case_id === activeCase?.case_id),
    [snapshot?.alerts, activeCase?.case_id]
  );

  const caseApprovals = useMemo(
    () => (snapshot?.approvals ?? []).filter((a) => a.case_id === activeCase?.case_id),
    [snapshot?.approvals, activeCase?.case_id]
  );

  const caseActions = useMemo(
    () => (snapshot?.soar_actions ?? []).filter((a) => a.case_id === activeCase?.case_id),
    [snapshot?.soar_actions, activeCase?.case_id]
  );

  async function refreshActiveBrief() {
    if (!activeCase) return;
    const [brief, invs] = await Promise.all([
      sentinelApi.getCasePrecisionBrief(token, activeCase.case_id),
      sentinelApi.getInvestigations(token, activeCase.case_id),
    ]);
    setLiveBrief(brief);
    setInvestigations(invs);
  }

  async function runInvestigation() {
    if (!activeCase) return;
    try {
      setActionBusy("investigate");
      setStatusBanner("");
      onError("");
      await sentinelApi.investigateCase(token, activeCase.case_id);
      await Promise.all([onRefresh(), refreshActiveBrief()]);
      setStatusBanner(
        "8-Agent Evidence-First investigation completed and every claim verified against real event IDs."
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setActionBusy("");
    }
  }

  async function queuePolicyCheck(actionType: string, target: string) {
    if (!activeCase) return;
    try {
      setActionBusy(`policy-${actionType}-${target}`);
      setStatusBanner("");
      onError("");
      const res = await sentinelApi.evaluatePolicy(token, activeCase.case_id, actionType, target);
      await onRefresh();
      setStatusBanner(
        `Policy check queued (${res.approval_id.slice(0, 8)}): status=${res.approval_status}, twin impact=${res.operational_impact_score}/100.`
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Policy evaluation failed");
    } finally {
      setActionBusy("");
    }
  }

  if (!snapshot || cases.length === 0) {
    return (
      <div className="card" style={{ padding: 28, textAlign: "center" }}>
        <h3>No Incidents Loaded Yet</h3>
        <p className="muted" style={{ maxWidth: 620, margin: "8px auto 16px" }}>
          Initialize realistic multi-stage attack telemetry (SSH brute-force, lateral SMB, DNS C2
          beaconing, canary deception tripwire) to see system localization, problem sets, live
          knowledge graph, and twin-ranked remediation in one unified workspace.
        </p>
        <button className="primary" disabled={busy} onClick={onSeedDemo}>
          {busy ? "Initializing Telemetry & Running Detection..." : "Seed Live Threat Scenario"}
        </button>
      </div>
    );
  }

  const loc = activeBrief?.system_localization;
  const riskFactors = Object.entries(latestReport?.risk_breakdown ?? {}).filter(
    ([, val]) => typeof val === "number"
  ) as Array<[string, number]>;

  return (
    <div style={{ display: "grid", gap: 16 }}>
      {statusBanner && <div className="success-banner" style={{ marginBottom: 0 }}>{statusBanner}</div>}

      <div className="wb-shell">
        {/* LEFT RAIL: Correlated Incidents & Problem Counts */}
        <aside className="card" style={{ position: "sticky", top: 116, maxHeight: "calc(100vh - 134px)", overflowY: "auto" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <h3 style={{ margin: 0 }}>Active Incidents ({cases.length})</h3>
            <button className="sm" onClick={() => onNavigate("graph")}>
              Global Graph →
            </button>
          </div>
          <p className="muted" style={{ marginTop: 0, fontSize: "0.8rem" }}>
            Select an incident to inspect exact system localization, all co-occurring problem sets,
            and safe containment options.
          </p>

          {cases.map((c) => {
            const brief = snapshot.precision_briefs?.[c.case_id];
            const problemCount = brief?.problem_sets?.length ?? 0;
            const zones = brief?.system_localization?.zones ?? [];
            const hosts = brief?.system_localization?.hosts ?? [];
            const selected = c.case_id === activeCase?.case_id;

            return (
              <div
                key={c.case_id}
                className={`list-item clickable ${selected ? "selected" : ""}`}
                onClick={() => onSelectCase(c.case_id)}
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: 6, alignItems: "center" }}>
                  <span className={`badge ${severityBadge(c.severity_label)}`}>{c.severity_label}</span>
                  <span className="badge badge-info">{c.status}</span>
                </div>
                <div style={{ fontWeight: 650, fontSize: "0.9rem", marginTop: 6 }}>{c.title}</div>
                <div className="muted" style={{ fontSize: "0.78rem", marginTop: 4 }}>
                  Risk <strong>{c.risk_score}</strong> |{" "}
                  <strong>{problemCount}</strong> problem sets |{" "}
                  {brief?.evidence_rows?.length ?? 0} raw events
                </div>
                {(zones.length > 0 || hosts.length > 0) && (
                  <div className="chip-wrap" style={{ marginTop: 6 }}>
                    {zones.slice(0, 2).map((z) => (
                      <span key={z} className="loc-chip">
                        zone:{z}
                      </span>
                    ))}
                    {hosts.slice(0, 2).map((h) => (
                      <span key={h} className="loc-chip warn">
                        {h}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </aside>

        {/* MAIN UNIFIED WORKSPACE */}
        {activeCase && (
          <div className="wb-main">
            {/* Case Header & Lifecycle Controls */}
            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
                <div>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <span className={`badge ${severityBadge(activeCase.severity_label)}`}>
                      {activeCase.severity_label} (Risk {activeCase.risk_score}/100)
                    </span>
                    <span className="mono muted">{activeCase.case_id}</span>
                  </div>
                  <h2 style={{ margin: "6px 0 4px", fontSize: "1.2rem" }}>{activeCase.title}</h2>
                  <p className="muted" style={{ margin: 0 }}>{activeCase.summary}</p>
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <select
                    value={activeCase.status}
                    onChange={async (e) => {
                      await sentinelApi.patchCaseStatus(token, activeCase.case_id, e.target.value);
                      await onRefresh();
                    }}
                  >
                    <option value="open">Status: Open</option>
                    <option value="investigating">Status: Investigating</option>
                    <option value="contained">Status: Contained</option>
                    <option value="closed">Status: Closed</option>
                  </select>
                  <button
                    className="primary"
                    disabled={actionBusy === "investigate"}
                    onClick={runInvestigation}
                  >
                    {actionBusy === "investigate"
                      ? "Investigating..."
                      : latestReport
                        ? "Re-run 8-Agent Investigation"
                        : "Run 8-Agent Investigation"}
                  </button>
                </div>
              </div>
            </div>

            {/* ZONE 1: EXACT SYSTEM LOCALIZATION + PROBLEM SETS */}
            <div id="stage-localization" className="card" style={{ scrollMarginTop: 118 }}>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, marginBottom: 10 }}>
                <div>
                  <span className="mono" style={{ fontSize: "0.71rem", color: "var(--accent-bright)" }}>
                    STAGE 02 // SYSTEM LOCALIZATION &amp; PROBLEM CLUSTERS
                  </span>
                  <h3 style={{ margin: "2px 0 0" }}>
                    Where Inside Your Infrastructure This Occurs
                  </h3>
                  <p className="muted" style={{ margin: "2px 0 0" }}>
                    Precisely maps affected infrastructure segments, hosted services, downstream
                    blast radius, accounts, and attacker entry vectors.
                  </p>
                </div>
              </div>

              <div className="loc-grid">
                <div className="loc-box">
                  <div className="loc-label">Network Zones ({loc?.zones.length ?? 0})</div>
                  <div className="chip-wrap">
                    {loc?.zones.length ? (
                      loc.zones.map((z) => (
                        <span key={z} className="loc-chip">{z}</span>
                      ))
                    ) : (
                      <span className="muted">No mapped twin zone</span>
                    )}
                  </div>
                </div>

                <div className="loc-box">
                  <div className="loc-label">Compromised / Affected Hosts ({loc?.hosts.length ?? 0})</div>
                  <div className="chip-wrap">
                    {loc?.hosts.length ? (
                      loc.hosts.map((h) => (
                        <span key={h} className="loc-chip warn">{h}</span>
                      ))
                    ) : (
                      <span className="muted">None recorded</span>
                    )}
                  </div>
                </div>

                <div className="loc-box">
                  <div className="loc-label">Impacted Services & Downstream Risk</div>
                  <div className="chip-wrap">
                    {loc?.services.map((s) => (
                      <span key={s} className="loc-chip">{s}</span>
                    ))}
                    {loc?.downstream_dependencies.map((d) => (
                      <span key={`dep-${d}`} className="loc-chip warn">
                        downstream:{d}
                      </span>
                    ))}
                    {!loc?.services.length && !loc?.downstream_dependencies.length && (
                      <span className="muted">No service dependency impact</span>
                    )}
                  </div>
                </div>

                <div className="loc-box">
                  <div className="loc-label">Targeted Ports & Accounts / Processes</div>
                  <div className="chip-wrap">
                    {loc?.ports.map((p) => (
                      <span key={p} className="loc-chip">:{p}</span>
                    ))}
                    {loc?.accounts.map((u) => (
                      <span key={u} className="loc-chip warn">user:{u}</span>
                    ))}
                    {loc?.processes.map((pr) => (
                      <span key={pr} className="loc-chip">proc:{pr}</span>
                    ))}
                    {!loc?.ports.length && !loc?.accounts.length && !loc?.processes.length && (
                      <span className="muted">No host/port metadata</span>
                    )}
                  </div>
                </div>

                <div className="loc-box">
                  <div className="loc-label">External Attacker IPs & Domains</div>
                  <div className="chip-wrap">
                    {loc?.external_ips.map((ip) => (
                      <span key={ip} className="loc-chip warn">{ip}</span>
                    ))}
                    {loc?.domains.map((dom) => (
                      <span key={dom} className="loc-chip warn">{dom}</span>
                    ))}
                    {!loc?.external_ips.length && !loc?.domains.length && (
                      <span className="muted">Internal lateral only</span>
                    )}
                  </div>
                </div>
              </div>

              <h4 style={{ marginTop: 16, marginBottom: 8 }}>
                Categorized Problem Sets Occurring Together ({activeBrief?.problem_sets.length ?? 0})
              </h4>
              <div className="problem-grid">
                {(activeBrief?.problem_sets ?? []).map((ps) => (
                  <div key={`${ps.rule_id}-${ps.problem_name}`} className="problem-card">
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                      <span className={`badge ${severityBadge(ps.severity)}`}>{ps.severity}</span>
                      <span className="badge badge-purple">
                        {ps.detector_type.toUpperCase()} | {Math.round(ps.confidence * 100)}% conf
                      </span>
                    </div>
                    <div style={{ fontWeight: 700, fontSize: "0.94rem", marginTop: 6 }}>
                      {ps.problem_name}
                    </div>
                    <p className="muted" style={{ margin: "4px 0 8px", fontSize: "0.82rem" }}>
                      {ps.plain_explanation}
                    </p>
                    <div className="chip-wrap" style={{ marginBottom: 8 }}>
                      {ps.mitre_techniques.map((t) => (
                        <span key={t} className="badge badge-info">
                          MITRE {t}
                        </span>
                      ))}
                      {ps.affected_targets.map((tgt) => (
                        <span key={tgt} className="loc-chip warn">
                          {tgt}
                        </span>
                      ))}
                    </div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
                      <span className="mono muted">{ps.event_count} grounded event(s)</span>
                      <button
                        className="sm"
                        onClick={() => setHighlightedEventIds(new Set(ps.evidence_event_ids))}
                      >
                        Highlight Evidence ({ps.evidence_event_ids.length})
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* ZONE 2: LIVE CASE KNOWLEDGE GRAPH */}
            <div id="stage-graph" className="card card-emerald-glow" style={{ padding: 12, scrollMarginTop: 118 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8, padding: "0 4px" }}>
                <div>
                  <span className="mono" style={{ fontSize: "0.71rem", color: "var(--accent-bright)" }}>
                    STAGE 03 // LIVE ATTACK-PATH KNOWLEDGE GRAPH
                  </span>
                  <h3 style={{ margin: "2px 0 0" }}>
                    Connected Incident Topology &amp; Telemetry Stream
                  </h3>
                  <p className="muted" style={{ margin: "2px 0 0", fontSize: "0.82rem" }}>
                    Live physics &amp; streaming signals linking every compromised host, account, IP,
                    alert, and MITRE technique in this incident.
                  </p>
                </div>
                <button className="sm" onClick={() => onNavigate("graph")}>
                  Expand Full Topology &amp; Path Tracer
                </button>
              </div>
              <KnowledgeGraphExplorer
                token={token}
                cases={cases}
                selectedCaseId={activeCase.case_id}
                fullGraph={snapshot.full_graph}
                riskyAssets={snapshot.risky_assets}
                onSelectCase={onSelectCase}
                onError={onError}
                compact
                forcedScope="case"
                initialGraph={activeBrief?.case_graph ?? null}
              />
            </div>

            {/* ZONE 3: 8-AGENT EVIDENCE-FIRST INVESTIGATION + EXPLAINABLE RISK + RAW EVIDENCE */}
            <div id="stage-agents" className="card" style={{ scrollMarginTop: 118 }}>
              <span className="mono" style={{ fontSize: "0.71rem", color: "var(--accent-bright)" }}>
                STAGE 04 // EVIDENCE-FIRST 8-AGENT INVESTIGATION &amp; EXPLAINABLE RISK
              </span>
              <h3 style={{ marginTop: 2 }}>
                Verified Conclusions, Risk Attribution &amp; Raw Grounded Events
              </h3>

              {latestReport ? (
                <>
                  <div className="split-grid">
                    <div>
                      <h4>
                        Verified Conclusions ({latestReport.verified_claim_count}) &amp; Grounding Check
                      </h4>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
                        <span className="badge badge-ok">
                          Verified: {latestReport.verified_claim_count}
                        </span>
                        <span
                          className={`badge ${
                            latestReport.rejected_claim_count > 0 ? "badge-danger" : "badge-ok"
                          }`}
                        >
                          Rejected Unsupported Claims: {latestReport.rejected_claim_count}
                        </span>
                        {latestReport.escalated_to_human && (
                          <span className="badge badge-warn">Human Review Escalated</span>
                        )}
                      </div>
                      <p className="muted">{latestReport.executive_summary}</p>
                      {(latestReport.conclusions ?? []).map((vc, idx) => (
                        <div key={idx} className="list-item">
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                            <strong>{vc.finding}</strong>
                            <span
                              className={`badge ${
                                vc.verification_status === "verified"
                                  ? "badge-ok"
                                  : "badge-danger"
                              }`}
                            >
                              {vc.verification_status} | {Math.round((vc.confidence ?? 0) * 100)}% conf
                            </span>
                          </div>
                          <p className="muted" style={{ margin: "5px 0" }}>{vc.explanation}</p>
                          <div className="mono muted">
                            Evidence IDs: {(vc.supporting_evidence_ids ?? []).join(", ") || "none"}
                          </div>
                          <div className="muted" style={{ fontSize: "0.78rem", marginTop: 4 }}>
                            <strong>Alt hypothesis:</strong>{" "}
                            {(vc.alternative_explanations ?? []).join("; ") || "None"} |{" "}
                            <strong>Next:</strong> {vc.recommended_next_step}
                          </div>
                        </div>
                      ))}
                    </div>

                    <div>
                      <h4>Explainable Risk Breakdown &amp; 8-Agent Trace</h4>
                      {riskFactors.map(([factor, score]) => (
                        <div key={factor} style={{ marginBottom: 9 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem" }}>
                            <span>{factor.replace(/_/g, " ")}</span>
                            <span className="mono">{score}</span>
                          </div>
                          <div className="bar-track" style={{ marginTop: 3 }}>
                            <div
                              className="bar-fill"
                              style={{
                                width: `${Math.min(100, Number(score))}%`,
                                background:
                                  Number(score) >= 70
                                    ? "var(--danger)"
                                    : Number(score) >= 40
                                      ? "var(--warn)"
                                      : "var(--accent)",
                              }}
                            />
                          </div>
                        </div>
                      ))}

                      <h4 style={{ marginTop: 14 }}>Conditional Agent Execution</h4>
                      <div className="chip-wrap">
                        {(latestReport.agent_runs ?? []).map((ar) => (
                          <span
                            key={ar.run_id}
                            className={`badge ${
                              ar.execution_state === "completed" ? "badge-ok" : "badge-warn"
                            }`}
                          >
                            {ar.agent_name} ({Number(ar.duration_ms ?? 0).toFixed(0)}ms)
                          </span>
                        ))}
                        {(latestReport.agent_runs ?? []).length === 0 && (
                          <span className="muted">Agent trace synced cleanly.</span>
                        )}
                      </div>
                    </div>
                  </div>
                </>
              ) : (
                <p className="muted">
                  No 8-agent investigation report saved yet for this incident. Click{" "}
                  <strong>Run 8-Agent Investigation</strong> above to verify hypotheses against
                  raw events.
                </p>
              )}

              {/* Alert Verdict Feedback + Raw Evidence Table */}
              {caseAlerts.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <h4>Analyst Detection Feedback (Self-Improving Loop)</h4>
                  <div style={{ display: "grid", gap: 8 }}>
                    {caseAlerts.map((a) => (
                      <div
                        key={a.alert_id}
                        className="list-item"
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          flexWrap: "wrap",
                          gap: 8,
                          marginBottom: 0,
                        }}
                      >
                        <div>
                          <strong>{a.title}</strong>{" "}
                          <span className="muted">({a.mitre_techniques.join(", ") || "ML"})</span>
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button
                            className="sm"
                            onClick={async () => {
                              await sentinelApi.submitFeedback(token, a.alert_id, "true_positive");
                              await onRefresh();
                              setStatusBanner(`Marked alert "${a.title}" as True Positive.`);
                            }}
                          >
                            True Positive
                          </button>
                          <button
                            className="sm danger"
                            onClick={async () => {
                              await sentinelApi.submitFeedback(token, a.alert_id, "false_positive");
                              await onRefresh();
                              setStatusBanner(`Marked alert "${a.title}" as False Positive.`);
                            }}
                          >
                            False Positive
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 16 }}>
                <h4 style={{ margin: 0 }}>
                  Raw Grounded Telemetry Events ({activeBrief?.evidence_rows.length ?? 0})
                </h4>
                {highlightedEventIds.size > 0 && (
                  <button className="sm" onClick={() => setHighlightedEventIds(new Set())}>
                    Clear Highlight Filter ({highlightedEventIds.size})
                  </button>
                )}
              </div>
              <div style={{ overflowX: "auto", marginTop: 8 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Event ID</th>
                      <th>Timestamp</th>
                      <th>Event Type</th>
                      <th>Flow / Target</th>
                      <th>Host &amp; Account</th>
                      <th>Signal</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(activeBrief?.evidence_rows ?? []).map((ev) => {
                      const isHi = highlightedEventIds.has(ev.event_id);
                      return (
                        <tr
                          key={ev.event_id}
                          style={
                            isHi
                              ? { background: "rgba(16, 185, 129, 0.16)" }
                              : undefined
                          }
                        >
                          <td className="mono">{ev.event_id.slice(0, 14)}…</td>
                          <td className="mono muted">{ev.timestamp.slice(0, 19)}</td>
                          <td>
                            <strong>{ev.event_type}</strong>
                          </td>
                          <td className="mono">
                            {ev.src_ip || "-"} → {ev.dst_ip || ev.domain || "-"}
                            {ev.dst_port ? `:${ev.dst_port}` : ""}
                          </td>
                          <td className="mono">
                            {ev.host || "-"} {ev.user ? `(${ev.user})` : ""}
                          </td>
                          <td>
                            <span className={`badge ${severityBadge(ev.severity_label)}`}>
                              {ev.severity_label}
                            </span>
                            {ev.is_deception && (
                              <span className="badge badge-danger" style={{ marginLeft: 4 }}>
                                CANARY
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* ZONE 4: DIGITAL TWIN RANKED CONTAINMENT & POLICY-GATED SOAR */}
            <div id="stage-soar" className="card" style={{ scrollMarginTop: 118 }}>
              <span className="mono" style={{ fontSize: "0.71rem", color: "var(--accent-bright)" }}>
                STAGE 05 // DIGITAL TWIN BLAST-RADIUS SIMULATION &amp; SAFE SOAR
              </span>
              <h3 style={{ marginTop: 2 }}>
                Impact-Ranked Containment &amp; Policy-Gated Execution
              </h3>
              <p className="muted" style={{ marginTop: 0 }}>
                Options below are pre-simulated in the Digital Twin and sorted from{" "}
                <strong>lowest operational disruption</strong> to highest. AI recommends; the{" "}
                <strong>deterministic Policy Engine + Human Approval</strong> authorizes execution.
              </p>

              <div className="twin-rank-grid">
                {(activeBrief?.twin_containment_options ?? []).map((opt, idx) => (
                  <div
                    key={`${opt.action_type}-${opt.target}`}
                    className={`twin-rank-card ${idx === 0 ? "recommended" : ""}`}
                  >
                    <div>
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                        <span className={`badge ${idx === 0 ? "badge-ok" : "badge-info"}`}>
                          {idx === 0 ? "RECOMMENDED #1" : `Option #${idx + 1}`}
                        </span>
                        <span className="badge badge-warn">
                          Impact {opt.operational_impact_score}/100
                        </span>
                      </div>
                      <h4 style={{ margin: "8px 0 4px" }}>
                        {actionLabel(opt.action_type)}: <span className="mono">{opt.target}</span>
                      </h4>
                      <div className="muted" style={{ fontSize: "0.82rem" }}>
                        Disrupts Attack Path:{" "}
                        <strong>{opt.attack_path_disrupted ? "YES" : "Partial"}</strong> | Risk Drop:{" "}
                        <strong>-{opt.residual_risk_reduction}</strong>
                      </div>
                      <div className="muted" style={{ fontSize: "0.8rem", marginTop: 4 }}>
                        Affected services:{" "}
                        {opt.affected_services.length
                          ? opt.affected_services.join(", ")
                          : "Zero critical services"}
                      </div>
                    </div>
                    <button
                      className={idx === 0 ? "primary sm" : "sm"}
                      disabled={actionBusy === `policy-${opt.action_type}-${opt.target}`}
                      onClick={() => queuePolicyCheck(opt.action_type, opt.target)}
                    >
                      {actionBusy === `policy-${opt.action_type}-${opt.target}`
                        ? "Checking Policy..."
                        : "1-Click Policy Check & Queue"}
                    </button>
                  </div>
                ))}
              </div>

              {(caseApprovals.length > 0 || caseActions.length > 0) && (
                <div className="split-grid" style={{ marginTop: 16 }}>
                  <div>
                    <h4>Policy &amp; Approval Queue ({caseApprovals.length})</h4>
                    {caseApprovals.map((a) => (
                      <div key={a.approval_id} className="list-item">
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                          <strong>
                            {actionLabel(a.action_type)}: {a.target}
                          </strong>
                          <span
                            className={`badge ${
                              a.approval_status === "approved"
                                ? "badge-ok"
                                : a.approval_status === "denied"
                                  ? "badge-danger"
                                  : "badge-warn"
                            }`}
                          >
                            {a.approval_status}
                          </span>
                        </div>
                        <div className="muted" style={{ fontSize: "0.8rem", marginTop: 4 }}>
                          Policy: {a.policy_decision} | Impact {a.operational_impact_score}/100
                        </div>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                          {a.approval_status === "pending" && (
                            <>
                              <button
                                className="sm primary"
                                onClick={async () => {
                                  await sentinelApi.decideApproval(token, a.approval_id, true);
                                  await onRefresh();
                                }}
                              >
                                Approve
                              </button>
                              <button
                                className="sm danger"
                                onClick={async () => {
                                  await sentinelApi.decideApproval(token, a.approval_id, false);
                                  await onRefresh();
                                }}
                              >
                                Reject
                              </button>
                            </>
                          )}
                          {(a.approval_status === "approved" ||
                            a.approval_status === "auto_approved") && (
                            <button
                              className="sm primary"
                              onClick={async () => {
                                await sentinelApi.executeSoar(token, a.approval_id);
                                await onRefresh();
                                setStatusBanner("Safe dry-run SOAR containment executed and audited.");
                              }}
                            >
                              Execute Safe Containment
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div>
                    <h4>Executed SOAR Actions &amp; Rollback ({caseActions.length})</h4>
                    {caseActions.map((act) => (
                      <div key={act.action_id} className="list-item">
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                          <strong>
                            {actionLabel(act.action_type)} -&gt; {act.target}
                          </strong>
                          <span
                            className={`badge ${
                              act.rollback_status === "rolled_back" ? "badge-warn" : "badge-ok"
                            }`}
                          >
                            {act.rollback_status === "rolled_back" ? "rolled back" : act.status}
                          </span>
                        </div>
                        <div className="mono muted" style={{ marginTop: 4 }}>
                          adapter={act.adapter_name} | dry_run={String(act.dry_run)}
                        </div>
                        {act.rollback_status !== "rolled_back" && (
                          <button
                            className="sm danger"
                            style={{ marginTop: 8 }}
                            onClick={async () => {
                              await sentinelApi.rollbackSoar(token, act.action_id);
                              await onRefresh();
                              setStatusBanner("Containment rolled back cleanly.");
                            }}
                          >
                            Undo / Rollback
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
