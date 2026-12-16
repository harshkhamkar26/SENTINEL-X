"""Unified dashboard snapshot & one-click demo orchestration endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.agents.orchestrator import AgentOrchestrator
from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.audit.service import AuditService
from sentinelx.core.config import Settings
from sentinelx.db.models import (
    AlertRecord,
    AuditLogRecord,
    CaseRecord,
    DetectionRuleRecord,
    EventRecord,
    MerkleAnchorRecord,
    MLModelVersionRecord,
    QuarantinedEvent,
    ResponseActionRecord,
    ResponseApprovalRecord,
    ThreatIntelRecord,
    User,
)
from sentinelx.detection.engine import DetectionEngineService
from sentinelx.graph.service import KnowledgeGraphService
from sentinelx.ingestion.normalizer import IngestionService
from sentinelx.intel.service import ThreatIntelService
from sentinelx.ml.pipeline import MLIntelligenceService
from sentinelx.policy.engine import PolicyEngineService
from sentinelx.posture.engine import PostureAssessmentService
from sentinelx.predictive.engine import PredictiveRiskService
from sentinelx.soar.adapters import SOARExecutorService
from sentinelx.synthetic.generator import SyntheticEventGenerator

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


def _seed_full_demo_flow(
    session: Session,
    *,
    actor: str,
    actor_role: str,
    model_dir: str,
    seed: int = 42,
) -> dict[str, Any]:
    """Run deterministic end-to-end demo seed: telemetry -> rules -> ML -> KG -> 8-agent."""
    suite = SyntheticEventGenerator(seed=seed).generate_mixed_suite()
    ingest = IngestionService(session).ingest_batch(suite, actor=actor, actor_role=actor_role)
    det = DetectionEngineService(session).run_detection(actor=actor, actor_role=actor_role)
    ThreatIntelService(session).ensure_default_indicators()
    session.commit()

    kg = KnowledgeGraphService(session)
    nodes, edges = kg.sync_from_database()

    # Train ML model if enough labeled samples exist
    ml_version = None
    try:
        ml_rep = MLIntelligenceService(session, model_dir=model_dir).train_and_register(
            actor=actor,
            actor_role=actor_role,
        )
        ml_version = ml_rep.version
    except ValueError:
        ml_version = None

    # Investigate open cases automatically if none investigated yet
    cases = list(session.execute(select(CaseRecord)).scalars().all())
    investigated = 0
    orch = AgentOrchestrator(session)
    for case in cases[:3]:
        investigated += 1
        orch.investigate_case(case.case_id, actor=actor, actor_role=actor_role, force_full=True)

    return {
        "accepted_events": ingest.accepted,
        "detections_created": det.detections_created,
        "cases_created": det.cases_created,
        "graph_nodes": nodes,
        "graph_edges": edges,
        "ml_version": ml_version,
        "cases_investigated": investigated,
    }


@router.post("/seed-full-demo")
def seed_full_demo(
    seed: int = 42,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Populate synthetic telemetry, Sigma detections, ML model, KG, and 8-agent reports."""
    return _seed_full_demo_flow(
        session,
        actor=current_user.username,
        actor_role=current_user.role,
        model_dir=settings.model_dir,
        seed=seed,
    )


@router.get("/snapshot")
def get_dashboard_snapshot(
    current_user: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Return full SOC workspace snapshot in one request (resilient for serverless)."""
    event_count = session.execute(select(func.count()).select_from(EventRecord)).scalar_one()
    if event_count == 0 and settings.auto_seed_on_empty:
        _seed_full_demo_flow(
            session,
            actor="system_autoseed",
            actor_role="system",
            model_dir=settings.model_dir,
            seed=42,
        )
        event_count = session.execute(select(func.count()).select_from(EventRecord)).scalar_one()

    DetectionEngineService(session).ensure_builtin_rules()
    ThreatIntelService(session).ensure_default_indicators()
    session.commit()

    kg = KnowledgeGraphService(session)
    kg.sync_from_database()

    cases = list(
        session.execute(select(CaseRecord).order_by(CaseRecord.opened_at.desc())).scalars().all()
    )
    alerts = list(
        session.execute(select(AlertRecord).order_by(AlertRecord.created_at.desc()).limit(50))
        .scalars()
        .all()
    )
    rules = list(
        session.execute(select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_id.asc()))
        .scalars()
        .all()
    )
    ml_models = list(
        session.execute(select(MLModelVersionRecord).order_by(MLModelVersionRecord.version.desc()))
        .scalars()
        .all()
    )
    approvals = list(
        session.execute(
            select(ResponseApprovalRecord).order_by(ResponseApprovalRecord.created_at.desc())
        )
        .scalars()
        .all()
    )
    soar_actions = list(
        session.execute(
            select(ResponseActionRecord).order_by(ResponseActionRecord.executed_at.desc())
        )
        .scalars()
        .all()
    )
    recent_audit = list(
        session.execute(select(AuditLogRecord).order_by(AuditLogRecord.seq.desc()).limit(25))
        .scalars()
        .all()
    )
    anchors = list(
        session.execute(select(MerkleAnchorRecord).order_by(MerkleAnchorRecord.to_seq.desc()))
        .scalars()
        .all()
    )
    intel_rows = list(session.execute(select(ThreatIntelRecord)).scalars().all())
    quarantine_count = session.execute(
        select(func.count()).select_from(QuarantinedEvent)
    ).scalar_one()

    posture = PostureAssessmentService(session).assess()
    predictive = PredictiveRiskService(session).forecast()
    audit_verify = AuditService(session).verify_chain()
    full_graph = kg.get_full_graph()
    risky_assets = kg.rank_risky_assets(top_n=10)

    return {
        "user": {"username": current_user.username, "role": current_user.role},
        "counts": {
            "events": event_count,
            "quarantined": quarantine_count,
            "cases": len(cases),
            "alerts": len(alerts),
            "rules": len(rules),
        },
        "posture": posture.model_dump(),
        "predictive": predictive.model_dump(),
        "audit_verify": audit_verify.model_dump(),
        "recent_audit": [
            {
                "seq": r.seq,
                "audit_id": r.audit_id,
                "timestamp": r.timestamp.isoformat(),
                "actor": r.actor,
                "actor_role": r.actor_role,
                "event_category": r.event_category,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "outcome": r.outcome,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
            }
            for r in recent_audit
        ],
        "anchors": [
            {
                "anchor_id": a.anchor_id,
                "from_seq": a.from_seq,
                "to_seq": a.to_seq,
                "record_count": a.record_count,
                "merkle_root": a.merkle_root,
                "anchor_backend": a.anchor_backend,
                "anchor_proof": a.anchor_proof,
                "verified": True,
            }
            for a in anchors
        ],
        "cases": [
            {
                "case_id": c.case_id,
                "title": c.title,
                "status": c.status,
                "priority": c.priority,
                "severity_label": c.severity_label,
                "risk_score": c.risk_score,
                "alert_count": c.alert_count,
                "mitre_techniques": c.mitre_techniques,
                "assigned_to": c.assigned_to,
                "summary": c.summary,
                "opened_at": c.opened_at.isoformat(),
            }
            for c in cases
        ],
        "alerts": [
            {
                "alert_id": a.alert_id,
                "title": a.title,
                "severity_label": a.severity_label,
                "severity_id": a.severity_id,
                "confidence": a.confidence,
                "status": a.status,
                "case_id": a.case_id,
                "entity_summary": a.entity_summary,
                "mitre_techniques": a.mitre_techniques,
                "detection_count": a.detection_count,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "status": r.status,
                "level": r.level,
                "description": r.description,
                "mitre_techniques": r.mitre_techniques,
                "enabled": r.enabled,
                "version": r.version,
            }
            for r in rules
        ],
        "ml_models": [
            {
                "model_id": m.model_id,
                "model_name": m.model_name,
                "model_type": m.model_type,
                "version": m.version,
                "threshold": m.threshold,
                "metrics": m.metrics,
                "status": m.status,
                "created_at": m.created_at.isoformat(),
            }
            for m in ml_models
        ],
        "approvals": [PolicyEngineService._to_out(a).model_dump() for a in approvals],
        "soar_actions": [SOARExecutorService._to_out(act).model_dump() for act in soar_actions],
        "intel_indicators": [
            {
                "indicator_type": i.indicator_type,
                "indicator_value": i.indicator_value,
                "verdict": i.verdict,
                "verified": i.verified,
                "source": i.source,
                "confidence": i.confidence,
                "mitre_techniques": i.mitre_techniques,
                "notes": i.notes,
            }
            for i in intel_rows
        ],
        "full_graph": full_graph.model_dump(),
        "risky_assets": [r.model_dump() for r in risky_assets],
    }
