"""SQLAlchemy 2.0 ORM models for SENTINEL-X Phase 1 and Knowledge Graph foundations."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def new_uuid() -> str:
    """Return a string UUID4 identifier."""
    return str(uuid4())


class Base(DeclarativeBase):
    """Declarative base for all SENTINEL-X ORM models."""


class User(Base):
    """Platform user account with RBAC role."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="analyst")
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class EventRecord(Base):
    """Normalized OCSF-aligned security event record."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_uuid)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)

    ocsf_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.3.0")
    ocsf_class_uid: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    ocsf_category_uid: Mapped[int] = mapped_column(Integer, nullable=False)
    ocsf_activity_id: Mapped[int] = mapped_column(Integer, nullable=False)
    ocsf_severity_id: Mapped[int] = mapped_column(Integer, index=True, nullable=False)

    src_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)

    user: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    host: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(256), index=True, nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    asset_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    action: Mapped[str] = mapped_column(String(64), nullable=False, default="observed")
    severity: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    severity_label: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), index=True, nullable=False)

    raw_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    raw_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)

    labels: Mapped[list[str]] = mapped_column("labels_json", JSON, nullable=False, default=list)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    is_deception: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False, default=False)
    injection_suspected: Mapped[bool] = mapped_column(
        Boolean, index=True, nullable=False, default=False
    )
    untrusted_payload: Mapped[dict] = mapped_column(
        "untrusted_payload_json", JSON, nullable=False, default=dict
    )
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )


class QuarantinedEvent(Base):
    """Malformed, invalid, or rejected payloads quarantined for inspection."""

    __tablename__ = "quarantined_events"

    quarantine_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    reason: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    error_details: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    raw_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )


class CaseRecord(Base):
    """Investigation case container linking correlated alerts and verified evidence."""

    __tablename__ = "cases"

    case_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="open")
    priority: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="medium")
    severity_label: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    mitre_techniques: Mapped[list[str]] = mapped_column(
        "mitre_techniques_json", JSON, nullable=False, default=list
    )
    assigned_to: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class DetectionRuleRecord(Base):
    """Versioned Sigma-compatible detection rule."""

    __tablename__ = "detection_rules"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="stable")
    level: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="medium")
    author: Mapped[str] = mapped_column(String(128), nullable=False, default="SENTINEL-X")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    logsource: Mapped[dict] = mapped_column("logsource_json", JSON, nullable=False, default=dict)
    detection: Mapped[dict] = mapped_column("detection_json", JSON, nullable=False, default=dict)
    mitre_techniques: Mapped[list[str]] = mapped_column(
        "mitre_techniques_json", JSON, nullable=False, default=list
    )
    enabled: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    yaml_content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class DetectionRecord(Base):
    """Rule, correlation, deception, or ML detection linked to a source event."""

    __tablename__ = "detections"

    detection_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    event_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("events.event_id", ondelete="CASCADE"), index=True, nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    rule_title: Mapped[str] = mapped_column(String(256), nullable=False)
    detector_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    severity_label: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    mitre_techniques: Mapped[list[str]] = mapped_column(
        "mitre_techniques_json", JSON, nullable=False, default=list
    )
    matched_fields: Mapped[dict] = mapped_column(
        "matched_fields_json", JSON, nullable=False, default=dict
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )


class AlertRecord(Base):
    """Correlated security alert grouped into an investigation case."""

    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity_label: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity_id: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="open")
    case_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="SET NULL"), index=True, nullable=True
    )
    correlation_key: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    entity_summary: Mapped[dict] = mapped_column(
        "entity_summary_json", JSON, nullable=False, default=dict
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        "mitre_techniques_json", JSON, nullable=False, default=list
    )
    detection_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AlertDetectionLink(Base):
    """Many-to-many link associating detections with alerts."""

    __tablename__ = "alert_detection_links"

    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.alert_id", ondelete="CASCADE"), primary_key=True
    )
    detection_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("detections.detection_id", ondelete="CASCADE"), primary_key=True
    )


class EvidenceRecord(Base):
    """Provenance-linked evidence supporting case findings and conclusions."""

    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="CASCADE"), index=True, nullable=False
    )
    event_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("events.event_id", ondelete="SET NULL"), index=True, nullable=True
    )
    detection_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("detections.detection_id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    raw_reference: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AnalystFeedbackRecord(Base):
    """Analyst feedback on alerts/detections for controlled improvement loops."""

    __tablename__ = "analyst_feedback"

    feedback_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.alert_id", ondelete="CASCADE"), index=True, nullable=False
    )
    rule_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    verdict: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    analyst: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class MLModelVersionRecord(Base):
    """Versioned ML model registry entry with evaluation metrics and drift baseline."""

    __tablename__ = "ml_model_versions"

    model_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    model_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    model_type: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    threshold: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    metrics: Mapped[dict] = mapped_column("metrics_json", JSON, nullable=False, default=dict)
    feature_names: Mapped[list[str]] = mapped_column(
        "feature_names_json", JSON, nullable=False, default=list
    )
    baseline_stats: Mapped[dict] = mapped_column(
        "baseline_stats_json", JSON, nullable=False, default=dict
    )
    artifact_path: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class ThreatIntelRecord(Base):
    """Verified or external threat intelligence indicator."""

    __tablename__ = "threat_intel"

    ioc_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    indicator_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    indicator_value: Mapped[str] = mapped_column(
        String(256), unique=True, index=True, nullable=False
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False, default="suspicious")
    verified: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False, default=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    mitre_techniques: Mapped[list[str]] = mapped_column(
        "mitre_techniques_json", JSON, nullable=False, default=list
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AgentRunRecord(Base):
    """Execution trace for an individual specialized investigation agent."""

    __tablename__ = "agent_runs"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="CASCADE"), index=True, nullable=False
    )
    agent_name: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    execution_state: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    uncertainty: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    input_summary: Mapped[dict] = mapped_column(
        "input_summary_json", JSON, nullable=False, default=dict
    )
    output_payload: Mapped[dict] = mapped_column(
        "output_payload_json", JSON, nullable=False, default=dict
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class InvestigationReportRecord(Base):
    """Evidence-verified multi-agent investigation report for a case."""

    __tablename__ = "investigation_reports"

    report_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="CASCADE"), index=True, nullable=False
    )
    routing_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    timeline: Mapped[list[dict]] = mapped_column(
        "timeline_json", JSON, nullable=False, default=list
    )
    hypotheses: Mapped[list[dict]] = mapped_column(
        "hypotheses_json", JSON, nullable=False, default=list
    )
    conclusions: Mapped[list[dict]] = mapped_column(
        "conclusions_json", JSON, nullable=False, default=list
    )
    verified_claim_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_claim_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    missing_evidence: Mapped[list[str]] = mapped_column(
        "missing_evidence_json", JSON, nullable=False, default=list
    )
    recommended_actions: Mapped[list[dict]] = mapped_column(
        "recommended_actions_json", JSON, nullable=False, default=list
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_breakdown: Mapped[dict] = mapped_column(
        "risk_breakdown_json", JSON, nullable=False, default=dict
    )
    escalated_to_human: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class ResponseApprovalRecord(Base):
    """Deterministic policy decision and human approval workflow record."""

    __tablename__ = "response_approvals"

    approval_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="CASCADE"), index=True, nullable=False
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    impact_level: Mapped[str] = mapped_column(String(32), nullable=False)
    operational_impact_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    policy_decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    approval_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    rollback_plan: Mapped[str] = mapped_column(Text, nullable=False)
    twin_simulation: Mapped[dict] = mapped_column(
        "twin_simulation_json", JSON, nullable=False, default=dict
    )
    requested_by: Mapped[str] = mapped_column(String(64), nullable=False)
    decided_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseActionRecord(Base):
    """Executed (or rolled back) allow-listed SOAR response action."""

    __tablename__ = "response_actions"

    action_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    approval_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("response_approvals.approval_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.case_id", ondelete="CASCADE"), index=True, nullable=False
    )
    adapter_name: Mapped[str] = mapped_column(String(64), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="executed")
    result_payload: Mapped[dict] = mapped_column(
        "result_payload_json", JSON, nullable=False, default=dict
    )
    rollback_status: Mapped[str] = mapped_column(String(32), nullable=False, default="available")
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MerkleAnchorRecord(Base):
    """Periodic Merkle root batch anchor for external audit verifiability."""

    __tablename__ = "merkle_anchors"

    anchor_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    from_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    to_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)
    anchor_backend: Mapped[str] = mapped_column(String(64), nullable=False)
    anchor_proof: Mapped[dict] = mapped_column(
        "anchor_proof_json", JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class EntityNode(Base):
    """Relational Knowledge Graph node representing security entities and indicators."""

    __tablename__ = "entity_nodes"
    __table_args__ = (UniqueConstraint("entity_type", "entity_key", name="uq_entity_type_key"),)

    node_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    entity_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    entity_key: Mapped[str] = mapped_column(String(256), index=True, nullable=False)
    attributes: Mapped[dict] = mapped_column("attributes_json", JSON, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class EntityEdge(Base):
    """Relational Knowledge Graph directed relationship edge with event provenance."""

    __tablename__ = "entity_edges"
    __table_args__ = (
        Index("ix_entity_edges_src_rel", "src_node_id", "relation_type"),
        Index("ix_entity_edges_dst_rel", "dst_node_id", "relation_type"),
    )

    edge_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    src_node_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("entity_nodes.node_id", ondelete="CASCADE"), nullable=False
    )
    dst_node_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("entity_nodes.node_id", ondelete="CASCADE"), nullable=False
    )
    relation_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    evidence_event_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("events.event_id", ondelete="SET NULL"), nullable=True
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AuditLogRecord(Base):
    """Append-only, SHA-256 hash-chained audit record."""

    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False, default=new_uuid)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )
    actor: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    event_category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict] = mapped_column("details_json", JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
