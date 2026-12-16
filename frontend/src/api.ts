export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  role: string;
}

export interface EvidenceEventDetail {
  event_id: string;
  timestamp: string;
  source: string;
  source_type: string;
  event_type: string;
  severity_label: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  user?: string | null;
  host?: string | null;
  process_name?: string | null;
  domain?: string | null;
  action: string;
  is_deception: boolean;
  injection_suspected: boolean;
  raw_reference: string;
}

export interface GraphNodeItem {
  node_id: string;
  entity_type: string;
  entity_key: string;
  attributes: Record<string, unknown>;
}

export interface GraphEdgeItem {
  edge_id: string;
  src_node_id: string;
  dst_node_id: string;
  relation_type: string;
  weight: number;
  evidence_event_id?: string | null;
}

export interface GraphSummary {
  node_count: number;
  edge_count: number;
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  shared_suspicious_entities: string[];
  evidence_events: Record<string, EvidenceEventDetail>;
}

export interface GraphPathItem {
  source: string;
  target: string;
  hops: number;
  node_keys: string[];
  relations: string[];
}

export interface RiskyAssetItem {
  entity_type: string;
  entity_key: string;
  degree: number;
  alert_connections: number;
  risk_centrality_score: number;
}

export interface CaseItem {
  case_id: string;
  title: string;
  status: string;
  priority: string;
  severity_label: string;
  risk_score: number;
  alert_count: number;
  mitre_techniques: string[];
  assigned_to?: string | null;
  summary: string;
  opened_at: string;
}

export interface AlertItem {
  alert_id: string;
  title: string;
  severity_label: string;
  severity_id: number;
  confidence: number;
  status: string;
  case_id?: string | null;
  entity_summary: Record<string, unknown>;
  mitre_techniques: string[];
  detection_count: number;
  created_at: string;
}

export interface CaseEvidenceItem {
  evidence_id: string;
  case_id: string;
  event_id?: string | null;
  detection_id?: string | null;
  evidence_type: string;
  summary: string;
  source: string;
  raw_reference: string;
  verified: boolean;
  created_at: string;
}

export interface InvestigationReport {
  report_id: string;
  case_id: string;
  routing_tier: string;
  executive_summary: string;
  timeline: Array<{
    timestamp: string;
    event_id: string;
    source: string;
    event_type: string;
    summary: string;
  }>;
  hypotheses: Array<{
    hypothesis_id: string;
    statement: string;
    supporting_evidence_ids: string[];
    contradicting_evidence_ids: string[];
    likelihood: number;
  }>;
  conclusions: Array<{
    finding: string;
    supporting_evidence_ids: string[];
    explanation: string;
    confidence: number;
    alternative_explanations: string[];
    missing_evidence: string[];
    recommended_next_step: string;
    verification_status: string;
    verification_notes?: string;
  }>;
  verified_claim_count: number;
  rejected_claim_count: number;
  missing_evidence: string[];
  recommended_actions: Array<{
    action_type: string;
    target: string;
    impact_level: string;
    rollback_plan: string;
    rationale: string;
  }>;
  risk_score: number;
  risk_breakdown: Record<string, unknown>;
  escalated_to_human: boolean;
  agent_runs: Array<{
    run_id: string;
    agent_name: string;
    execution_state: string;
    duration_ms: number;
    confidence: number;
    uncertainty: number;
  }>;
}

export interface TwinSimulationResult {
  action_type: string;
  target: string;
  target_found_in_twin: boolean;
  affected_assets: string[];
  affected_services: string[];
  operational_impact_score: number;
  attack_path_disrupted: boolean;
  residual_risk_reduction: number;
  lower_impact_alternatives: string[];
  notes: string[];
}

export interface TwinTopologySnapshot {
  asset_count: number;
  assets: Array<{
    asset_id: string;
    asset_type: string;
    zone: string;
    criticality: number;
    services_hosted: string[];
    security_controls: string[];
    exposure: number;
  }>;
  dependencies: Array<{ from: string; to: string }>;
}

export interface PolicyEvaluation {
  approval_id: string;
  case_id: string;
  action_type: string;
  target: string;
  impact_level: string;
  operational_impact_score: number;
  policy_decision: string;
  approval_status: string;
  rollback_plan: string;
  twin_simulation?: TwinSimulationResult;
}

export interface SOARActionItem {
  action_id: string;
  approval_id: string;
  case_id: string;
  adapter_name: string;
  action_type: string;
  target: string;
  dry_run: boolean;
  status: string;
  rollback_status: string;
  executed_at: string;
  rolled_back_at?: string | null;
}

export interface PostureAssessment {
  overall_csf_score: number;
  overall_ai_rmf_score: number;
  audit_chain_valid: boolean;
  dimensions: Array<{
    framework: string;
    function_name: string;
    score: number;
    evidence_summary: string;
  }>;
}

export interface PredictiveRiskReport {
  evaluated_events: number;
  elevated_entities: Array<{
    entity_type: string;
    entity_key: string;
    classification: string;
    predicted_risk_score: number;
    ci_low: number;
    ci_high: number;
    trend: string;
    supporting_evidence_ids: string[];
    reasons: string[];
    exposed_attack_paths: string[];
  }>;
  emerging_patterns: string[];
}

export interface PredictiveBacktest {
  holdout_samples: number;
  model_brier_score: number;
  baseline_brier_score: number;
  model_f1: number;
  baseline_f1: number;
}

export interface ValidationReport {
  scenarios_run: number;
  scenarios_passed: number;
  covered_techniques: string[];
  detection_gaps: string[];
  coverage_ratio: number;
  regression_passed: boolean;
  scenario_results: Array<{
    scenario_name: string;
    expected_techniques: string[];
    detected_techniques: string[];
    matched_rules: string[];
    passed: boolean;
  }>;
}

export interface ImprovementReport {
  rules_evaluated: number;
  feedback_records_analyzed: number;
  rule_stats: Array<{
    rule_id: string;
    title: string;
    total_detections: number;
    true_positives: number;
    false_positives: number;
    precision_estimate: number;
    weak_rule_flagged: boolean;
  }>;
  candidate_proposals: Array<{
    target_rule_id: string;
    proposal_summary: string;
    candidate_status: string;
    historical_matches_before: number;
    historical_matches_after: number;
    false_positive_reduction: number;
  }>;
}

export interface MerkleAnchorItem {
  anchor_id: string;
  from_seq: number;
  to_seq: number;
  record_count: number;
  merkle_root: string;
  anchor_backend: string;
  anchor_proof?: Record<string, unknown>;
  verified: boolean;
}

export interface MerkleInclusionProof {
  seq: number;
  audit_id: string;
  entry_hash: string;
  anchor_id: string;
  anchor_backend: string;
  merkle_root: string;
  proof: Array<{ position: "left" | "right"; sibling_hash: string }>;
  verified: boolean;
}

export interface MLScoreItem {
  event_id: string;
  model_version: number;
  attack_probability: number;
  anomaly_score: number;
  combined_risk_score: number;
  predicted_malicious: boolean;
  top_attributions: Array<{
    feature: string;
    value: number;
    shap_contribution: number;
  }>;
}

export interface DriftReport {
  model_version: number;
  evaluated_samples: number;
  overall_max_psi: number;
  drift_detected: boolean;
  features: Array<{ feature: string; psi: number; mean_shift_z: number; drifted: boolean }>;
}

export interface AuditRecordItem {
  seq: number;
  audit_id: string;
  timestamp: string;
  actor: string;
  actor_role: string;
  event_category: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  prev_hash: string;
  entry_hash: string;
}

export interface SigmaRuleItem {
  rule_id: string;
  title: string;
  status: string;
  level: string;
  description: string;
  mitre_techniques: string[];
  enabled: boolean;
  version: number;
}

export interface CasePrecisionBrief {
  case_id: string;
  system_localization: {
    hosts: string[];
    zones: string[];
    services: string[];
    downstream_dependencies: string[];
    ports: number[];
    accounts: string[];
    processes: string[];
    domains: string[];
    external_ips: string[];
  };
  problem_sets: Array<{
    rule_id: string;
    problem_name: string;
    detector_type: string;
    severity: string;
    confidence: number;
    mitre_techniques: string[];
    affected_targets: string[];
    event_count: number;
    evidence_event_ids: string[];
    plain_explanation: string;
  }>;
  evidence_rows: Array<{
    event_id: string;
    timestamp: string;
    source: string;
    event_type: string;
    severity_label: string;
    src_ip?: string | null;
    dst_ip?: string | null;
    dst_port?: number | null;
    user?: string | null;
    host?: string | null;
    process_name?: string | null;
    domain?: string | null;
    action: string;
    is_deception: boolean;
    raw_reference: string;
  }>;
  twin_containment_options: TwinSimulationResult[];
  case_graph: GraphSummary;
  latest_investigation: InvestigationReport | null;
}

export interface QuarantinedItem {
  quarantine_id: string;
  source: string;
  reason: string;
  error_details: string;
  raw_payload: string;
  received_at: string;
}

export interface DashboardSnapshot {
  user: { username: string; role: string };
  counts: {
    events: number;
    quarantined: number;
    cases: number;
    alerts: number;
    rules: number;
  };
  posture: PostureAssessment;
  predictive: PredictiveRiskReport;
  audit_verify: { valid: boolean; checked_records: number; latest_hash: string };
  recent_audit: AuditRecordItem[];
  anchors: MerkleAnchorItem[];
  cases: CaseItem[];
  alerts: AlertItem[];
  rules: SigmaRuleItem[];
  ml_models: Array<{
    model_id: string;
    model_name: string;
    model_type: string;
    version: number;
    threshold: number;
    metrics: Record<string, number>;
    status: string;
    created_at: string;
  }>;
  approvals: PolicyEvaluation[];
  soar_actions: SOARActionItem[];
  intel_indicators: Array<{
    indicator_type: string;
    indicator_value: string;
    verdict: string;
    verified: boolean;
    source: string;
    confidence: number;
    mitre_techniques: string[];
    notes: string;
  }>;
  full_graph: GraphSummary;
  risky_assets: RiskyAssetItem[];
  precision_briefs: Record<string, CasePrecisionBrief>;
}

async function apiRequest<T>(path: string, token: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const resp = await fetch(path, { ...options, headers });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`${resp.status}: ${text}`);
  }
  return (await resp.json()) as T;
}

export async function login(username: string, password: string): Promise<AuthTokenResponse> {
  const form = new URLSearchParams({ username, password });
  const resp = await fetch("/api/v1/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  if (!resp.ok) {
    throw new Error(await resp.text());
  }
  return (await resp.json()) as AuthTokenResponse;
}

export const sentinelApi = {
  getSnapshot: (token: string) => apiRequest<DashboardSnapshot>("/api/v1/dashboard/snapshot", token),
  getCasePrecisionBrief: (token: string, caseId: string) =>
    apiRequest<CasePrecisionBrief>(`/api/v1/dashboard/cases/${caseId}/precision-brief`, token),
  seedFullDemo: (token: string, seed = 42) =>
    apiRequest<Record<string, unknown>>(`/api/v1/dashboard/seed-full-demo?seed=${seed}`, token, {
      method: "POST",
    }),
  runDetection: (token: string) => apiRequest("/api/v1/detection/run", token, { method: "POST" }),
  uploadTelemetry: (
    token: string,
    format: "json" | "csv" | "zeek",
    content: string,
    source_name: string
  ) =>
    apiRequest<{
      ingest: { accepted: number; deduplicated: number; quarantined: number };
      detection: { detections_created: number; cases_created: number } | null;
    }>("/api/v1/ingestion/upload", token, {
      method: "POST",
      body: JSON.stringify({ format, content, source_name, run_detection: true }),
    }),
  getQuarantine: (token: string) => apiRequest<QuarantinedItem[]>("/api/v1/events/quarantine", token),
  getCaseEvidence: (token: string, caseId: string) =>
    apiRequest<CaseEvidenceItem[]>(`/api/v1/cases/${caseId}/evidence`, token),
  patchCaseStatus: (token: string, caseId: string, status: string) =>
    apiRequest<CaseItem>(`/api/v1/cases/${caseId}`, token, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  submitFeedback: (
    token: string,
    alertId: string,
    verdict: "true_positive" | "false_positive",
    rule_id?: string
  ) =>
    apiRequest(`/api/v1/alerts/${alertId}/feedback`, token, {
      method: "POST",
      body: JSON.stringify({ verdict, rule_id, notes: `Submitted via SOC Console (${verdict})` }),
    }),
  investigateCase: (token: string, caseId: string) =>
    apiRequest<InvestigationReport>(`/api/v1/investigations/run/${caseId}?force_full=true`, token, {
      method: "POST",
    }),
  getInvestigations: (token: string, caseId: string) =>
    apiRequest<InvestigationReport[]>(`/api/v1/investigations/${caseId}`, token),
  getCaseGraph: (token: string, caseId: string) =>
    apiRequest<GraphSummary>(`/api/v1/graph/cases/${caseId}`, token),
  getFullGraph: (token: string) => apiRequest<GraphSummary>("/api/v1/graph/full", token),
  findGraphPaths: (token: string, source: string, target: string) =>
    apiRequest<GraphPathItem[]>(
      `/api/v1/graph/paths?source=${encodeURIComponent(source)}&target=${encodeURIComponent(target)}`,
      token
    ),
  getTwinSnapshot: (token: string) =>
    apiRequest<TwinTopologySnapshot>("/api/v1/twin/snapshot", token),
  simulateTwin: (token: string, action_type: string, target: string) =>
    apiRequest<TwinSimulationResult>("/api/v1/twin/simulate", token, {
      method: "POST",
      body: JSON.stringify({ action_type, target }),
    }),
  evaluatePolicy: (token: string, case_id: string, action_type: string, target: string) =>
    apiRequest<PolicyEvaluation>("/api/v1/policy/evaluate", token, {
      method: "POST",
      body: JSON.stringify({ case_id, action_type, target }),
    }),
  decideApproval: (token: string, approvalId: string, approved: boolean) =>
    apiRequest<PolicyEvaluation>(`/api/v1/approvals/${approvalId}/decide`, token, {
      method: "POST",
      body: JSON.stringify({ approved }),
    }),
  executeSoar: (token: string, approvalId: string) =>
    apiRequest<SOARActionItem>(`/api/v1/soar/execute/${approvalId}`, token, {
      method: "POST",
      body: JSON.stringify({ dry_run: true }),
    }),
  rollbackSoar: (token: string, actionId: string) =>
    apiRequest<SOARActionItem>(`/api/v1/soar/rollback/${actionId}`, token, {
      method: "POST",
    }),
  getPredictiveBacktest: (token: string) =>
    apiRequest<PredictiveBacktest>("/api/v1/predictive/backtest", token),
  getImprovementReport: (token: string) =>
    apiRequest<ImprovementReport>("/api/v1/improvement/report", token),
  runValidation: (token: string) =>
    apiRequest<ValidationReport>("/api/v1/validation/run", token, { method: "POST" }),
  getExecutiveReport: (token: string) =>
    apiRequest<{ markdown_summary: string }>("/api/v1/reports/executive", token),
  createMerkleAnchor: (token: string) =>
    apiRequest<MerkleAnchorItem>("/api/v1/audit/merkle/anchor", token, { method: "POST" }),
  verifyMerkleAnchor: (token: string, anchorId: string) =>
    apiRequest<MerkleAnchorItem>(`/api/v1/audit/merkle/verify/${anchorId}`, token),
  getMerkleProof: (token: string, seq: number) =>
    apiRequest<MerkleInclusionProof>(`/api/v1/audit/merkle/proof/${seq}`, token),
  trainML: (token: string) =>
    apiRequest<{ model_id: string; version: number; metrics: Record<string, number> }>(
      "/api/v1/ml/train",
      token,
      { method: "POST", body: JSON.stringify({ model_name: "sentinelx-flow-rf" }) }
    ),
  scoreML: (token: string) =>
    apiRequest<MLScoreItem[]>("/api/v1/ml/score", token, {
      method: "POST",
      body: JSON.stringify({ create_detections: true }),
    }),
  getDrift: (token: string) => apiRequest<DriftReport>("/api/v1/ml/drift", token),
};
