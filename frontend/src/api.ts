export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  role: string;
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
  summary: string;
  opened_at: string;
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
  }>;
  verified_claim_count: number;
  rejected_claim_count: number;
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
  }>;
}

export interface GraphSummary {
  node_count: number;
  edge_count: number;
  nodes: Array<{ node_id: string; entity_type: string; entity_key: string }>;
  edges: Array<{ edge_id: string; src_node_id: string; dst_node_id: string; relation_type: string }>;
  shared_suspicious_entities: string[];
}

export interface TwinSimulationResult {
  action_type: string;
  target: string;
  affected_assets: string[];
  affected_services: string[];
  operational_impact_score: number;
  attack_path_disrupted: boolean;
  residual_risk_reduction: number;
  lower_impact_alternatives: string[];
  notes: string[];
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
    reasons: string[];
  }>;
  emerging_patterns: string[];
}

export interface ValidationReport {
  scenarios_run: number;
  scenarios_passed: number;
  covered_techniques: string[];
  detection_gaps: string[];
  coverage_ratio: number;
  regression_passed: boolean;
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

async function apiRequest<T>(
  path: string,
  token: string,
  options: RequestInit = {}
): Promise<T> {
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
  getCases: (token: string) => apiRequest<CaseItem[]>("/api/v1/cases", token),
  runDetection: (token: string) => apiRequest("/api/v1/detection/run", token, { method: "POST" }),
  investigateCase: (token: string, caseId: string) =>
    apiRequest<InvestigationReport>(`/api/v1/investigations/run/${caseId}`, token, {
      method: "POST",
    }),
  getInvestigations: (token: string, caseId: string) =>
    apiRequest<InvestigationReport[]>(`/api/v1/investigations/${caseId}`, token),
  getCaseGraph: (token: string, caseId: string) =>
    apiRequest<GraphSummary>(`/api/v1/graph/cases/${caseId}`, token),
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
  getApprovals: (token: string) => apiRequest<PolicyEvaluation[]>("/api/v1/approvals", token),
  decideApproval: (token: string, approvalId: string, approved: boolean) =>
    apiRequest<PolicyEvaluation>(`/api/v1/approvals/${approvalId}/decide`, token, {
      method: "POST",
      body: JSON.stringify({ approved }),
    }),
  executeSoar: (token: string, approvalId: string) =>
    apiRequest(`/api/v1/soar/execute/${approvalId}`, token, {
      method: "POST",
      body: JSON.stringify({ dry_run: true }),
    }),
  getPosture: (token: string) =>
    apiRequest<PostureAssessment>("/api/v1/posture/assessment", token),
  getPredictiveRisk: (token: string) =>
    apiRequest<PredictiveRiskReport>("/api/v1/predictive/risk", token),
  runValidation: (token: string) =>
    apiRequest<ValidationReport>("/api/v1/validation/run", token, { method: "POST" }),
  verifyAudit: (token: string) =>
    apiRequest<{ valid: boolean; checked_records: number; latest_hash: string }>(
      "/api/v1/audit/verify",
      token
    ),
  createMerkleAnchor: (token: string) =>
    apiRequest<MerkleAnchorItem>("/api/v1/audit/merkle/anchor", token, { method: "POST" }),
  listMerkleAnchors: (token: string) =>
    apiRequest<MerkleAnchorItem[]>("/api/v1/audit/merkle/anchors", token),
  verifyMerkleAnchor: (token: string, anchorId: string) =>
    apiRequest<MerkleAnchorItem>(`/api/v1/audit/merkle/verify/${anchorId}`, token),
  getMerkleProof: (token: string, seq: number) =>
    apiRequest<MerkleInclusionProof>(`/api/v1/audit/merkle/proof/${seq}`, token),
  seedSynthetic: (token: string, seed = 42) =>
    apiRequest<{ accepted: number }>(`/api/v1/events/seed-synthetic?seed=${seed}`, token, {
      method: "POST",
    }),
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
