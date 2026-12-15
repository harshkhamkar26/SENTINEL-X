"""Strict input/output schemas and shared state for the 8-agent investigation engine."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class AgentExecutionState(StrEnum):
    """Execution lifecycle state for an agent step."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"
    ESCALATED = "escalated"


class StructuredConclusion(BaseModel):
    """Evidence-first conclusion schema required for every significant AI finding."""

    finding: str
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    explanation: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    alternative_explanations: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    recommended_next_step: str
    verification_status: Literal["verified", "rejected_unsupported", "downgraded_partial"] = (
        "verified"
    )
    verification_notes: str = ""


class Hypothesis(BaseModel):
    """Competing incident hypothesis evaluated during investigation."""

    hypothesis_id: str
    statement: str
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    likelihood: float = Field(..., ge=0.0, le=1.0)


class TimelineEntry(BaseModel):
    """Chronological event/detection entry inside a reconstructed incident timeline."""

    timestamp: str
    event_id: str
    source: str
    event_type: str
    summary: str


class AgentMessage(BaseModel):
    """Inter-agent communication trace entry."""

    timestamp: datetime
    sender: str
    recipient: str
    message_type: str
    payload_summary: str


class RiskBreakdown(BaseModel):
    """Transparent 7-factor explainable SOC risk score breakdown (0-100)."""

    asset_criticality: float
    threat_severity: float
    event_confidence: float
    exposure: float
    behavioural_anomaly: float
    historical_context: float
    business_impact: float
    total_risk_score: float
    severity_tier: Literal["low", "medium", "high", "critical"]
    rationale: list[str]


class ProposedResponseOption(BaseModel):
    """Response recommendation produced by ResponsePlanningAgent (never auto-authorized)."""

    action_type: Literal["block_ip", "isolate_host", "disable_user", "create_ticket"]
    target: str
    impact_level: Literal["low", "medium", "high"]
    permitted_by_catalog: bool
    rollback_plan: str
    rationale: str


class AgentStepOutput(BaseModel):
    """Standardized output envelope returned by every specialized agent."""

    agent_name: str
    execution_state: AgentExecutionState
    confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty: float = Field(..., ge=0.0, le=1.0)
    summary: str
    conclusions: list[StructuredConclusion] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class InvestigationContext(BaseModel):
    """Shared investigation context passed through the deterministic orchestrator."""

    case_id: str
    case_title: str
    case_severity: str
    routing_tier: Literal["triage_only", "full_investigation"] = "full_investigation"
    events: list[dict[str, Any]] = Field(default_factory=list)
    detections: list[dict[str, Any]] = Field(default_factory=list)
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    valid_event_ids: set[str] = Field(default_factory=set)
    valid_detection_ids: set[str] = Field(default_factory=set)
    event_timestamps: dict[str, str] = Field(default_factory=dict)
    graph_summary: dict[str, Any] = Field(default_factory=dict)
    verified_intel: list[dict[str, Any]] = Field(default_factory=list)
    unverified_intel: list[dict[str, Any]] = Field(default_factory=list)
    mitre_details: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    proposed_actions: list[ProposedResponseOption] = Field(default_factory=list)
    risk_breakdown: RiskBreakdown | None = None
    all_conclusions: list[StructuredConclusion] = Field(default_factory=list)
    verified_conclusions: list[StructuredConclusion] = Field(default_factory=list)
    rejected_conclusions: list[StructuredConclusion] = Field(default_factory=list)
    communication_log: list[AgentMessage] = Field(default_factory=list)
    escalated_to_human: bool = False
    escalation_reasons: list[str] = Field(default_factory=list)


class InvestigationReportOut(BaseModel):
    """Final persisted investigation report returned by API."""

    report_id: str
    case_id: str
    routing_tier: str
    executive_summary: str
    timeline: list[dict[str, Any]]
    hypotheses: list[dict[str, Any]]
    conclusions: list[dict[str, Any]]
    verified_claim_count: int
    rejected_claim_count: int
    missing_evidence: list[str]
    recommended_actions: list[dict[str, Any]]
    risk_score: float
    risk_breakdown: dict[str, Any]
    escalated_to_human: bool
    agent_runs: list[dict[str, Any]] = Field(default_factory=list)
