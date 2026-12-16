"""Unified dashboard snapshot, precision localization briefs, and demo orchestration."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import networkx as nx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.audit.service import AuditService
from sentinelx.core.config import Settings
from sentinelx.db.demo_seed import ensure_demo_seeded_if_empty, seed_full_demo_flow
from sentinelx.db.models import (
    AgentRunRecord,
    AlertDetectionLink,
    AlertRecord,
    AuditLogRecord,
    CaseRecord,
    DetectionRecord,
    DetectionRuleRecord,
    EventRecord,
    EvidenceRecord,
    InvestigationReportRecord,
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
from sentinelx.intel.service import ThreatIntelService
from sentinelx.policy.engine import PolicyEngineService
from sentinelx.posture.engine import PostureAssessmentService
from sentinelx.predictive.engine import PredictiveRiskService
from sentinelx.soar.adapters import SOARExecutorService
from sentinelx.twin.simulator import DigitalTwinSimulator

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


def build_case_precision_brief(
    session: Session,
    case: CaseRecord,
    *,
    kg: KnowledgeGraphService | None = None,
    twin: DigitalTwinSimulator | None = None,
) -> dict[str, Any]:
    """Build exact system localization, problem sets, grounded evidence, and twin options."""
    kg_svc = kg or KnowledgeGraphService(session)
    twin_sim = twin or DigitalTwinSimulator()

    alerts = list(
        session.execute(select(AlertRecord).where(AlertRecord.case_id == case.case_id))
        .scalars()
        .all()
    )
    alert_ids = [a.alert_id for a in alerts]
    det_ids: set[str] = set()
    if alert_ids:
        det_ids.update(
            session.execute(
                select(AlertDetectionLink.detection_id).where(
                    AlertDetectionLink.alert_id.in_(alert_ids)
                )
            )
            .scalars()
            .all()
        )

    ev_links = list(
        session.execute(select(EvidenceRecord).where(EvidenceRecord.case_id == case.case_id))
        .scalars()
        .all()
    )
    for row in ev_links:
        if row.detection_id:
            det_ids.add(row.detection_id)

    detections = (
        list(
            session.execute(
                select(DetectionRecord).where(DetectionRecord.detection_id.in_(det_ids))
            )
            .scalars()
            .all()
        )
        if det_ids
        else []
    )
    event_ids = {d.event_id for d in detections} | {r.event_id for r in ev_links if r.event_id}
    events = (
        list(
            session.execute(
                select(EventRecord)
                .where(EventRecord.event_id.in_(event_ids))
                .order_by(EventRecord.timestamp.asc())
            )
            .scalars()
            .all()
        )
        if event_ids
        else []
    )

    hosts = sorted({e.host for e in events if e.host})
    accounts = sorted({e.user for e in events if e.user})
    processes = sorted({e.process_name for e in events if e.process_name})
    domains = sorted({e.domain for e in events if e.domain})
    ports = sorted({int(e.dst_port) for e in events if e.dst_port is not None})
    external_ips = sorted(
        {
            ip
            for e in events
            for ip in (e.src_ip, e.dst_ip)
            if ip and not ip.startswith("10.") and not ip.startswith("192.168.")
        }
    )

    zones: set[str] = set()
    services: set[str] = set()
    downstream: set[str] = set()
    for h in hosts:
        asset = twin_sim.assets.get(h)
        if asset:
            zones.add(asset.zone)
            services.update(asset.services_hosted)
            if h in twin_sim.dependency_graph:
                downstream.update(nx.descendants(twin_sim.dependency_graph, h))
    for acct in accounts:
        services.update(twin_sim.service_users.get(acct, []))

    # Group detections into precise problem sets
    grouped_dets: dict[str, list[DetectionRecord]] = defaultdict(list)
    for d in detections:
        grouped_dets[d.rule_id].append(d)

    problem_sets: list[dict[str, Any]] = []
    for rule_id, dets in grouped_dets.items():
        top = dets[0]
        ev_refs = sorted({d.event_id for d in dets})
        matched_evs = [e for e in events if e.event_id in ev_refs]
        targets = sorted({e.host or e.dst_ip or e.domain or "local" for e in matched_evs})
        problem_sets.append(
            {
                "rule_id": rule_id,
                "problem_name": top.rule_title,
                "detector_type": top.detector_type,
                "severity": top.severity_label,
                "confidence": round(max(d.confidence for d in dets), 3),
                "mitre_techniques": sorted({t for d in dets for t in (d.mitre_techniques or [])}),
                "affected_targets": targets,
                "event_count": len(ev_refs),
                "evidence_event_ids": ev_refs,
                "plain_explanation": (
                    f"{len(ev_refs)} telemetry event(s) matched '{top.rule_title}' targeting "
                    f"{', '.join(targets)}."
                ),
            }
        )
    problem_sets.sort(key=lambda p: p["confidence"], reverse=True)

    # Pre-simulate ranked containment options using Digital Twin
    twin_options: list[dict[str, Any]] = []
    if external_ips:
        sim = twin_sim.simulate_response(action_type="block_ip", target=external_ips[0])
        twin_options.append(sim.model_dump())
    for acct in accounts:
        if not acct.startswith("canary"):
            sim = twin_sim.simulate_response(action_type="disable_user", target=acct)
            twin_options.append(sim.model_dump())
            break
    if hosts:
        sim = twin_sim.simulate_response(action_type="isolate_host", target=hosts[0])
        twin_options.append(sim.model_dump())
    twin_options.sort(key=lambda item: item["operational_impact_score"])

    latest_report = (
        session.execute(
            select(InvestigationReportRecord)
            .where(InvestigationReportRecord.case_id == case.case_id)
            .order_by(InvestigationReportRecord.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )

    latest_inv_dto = None
    if latest_report is not None:
        agent_runs = (
            session.execute(
                select(AgentRunRecord)
                .where(AgentRunRecord.case_id == case.case_id)
                .order_by(AgentRunRecord.created_at.asc())
            )
            .scalars()
            .all()
        )
        latest_inv_dto = {
            "report_id": latest_report.report_id,
            "case_id": latest_report.case_id,
            "routing_tier": latest_report.routing_tier,
            "executive_summary": latest_report.executive_summary,
            "timeline": latest_report.timeline or [],
            "hypotheses": latest_report.hypotheses or [],
            "conclusions": latest_report.conclusions or [],
            "verified_claim_count": latest_report.verified_claim_count,
            "rejected_claim_count": latest_report.rejected_claim_count,
            "missing_evidence": latest_report.missing_evidence or [],
            "recommended_actions": latest_report.recommended_actions or [],
            "risk_score": latest_report.risk_score,
            "risk_breakdown": latest_report.risk_breakdown or {},
            "escalated_to_human": latest_report.escalated_to_human,
            "agent_runs": [
                {
                    "run_id": r.run_id,
                    "agent_name": r.agent_name,
                    "execution_state": r.execution_state,
                    "duration_ms": r.duration_ms,
                    "confidence": r.confidence,
                    "uncertainty": r.uncertainty,
                }
                for r in agent_runs
            ],
        }

    return {
        "case_id": case.case_id,
        "system_localization": {
            "hosts": hosts,
            "zones": sorted(zones) or ["unmapped"],
            "services": sorted(services),
            "downstream_dependencies": sorted(downstream),
            "ports": ports,
            "accounts": accounts,
            "processes": processes,
            "domains": domains,
            "external_ips": external_ips,
        },
        "problem_sets": problem_sets,
        "evidence_rows": [
            {
                "event_id": e.event_id,
                "timestamp": e.timestamp.isoformat(),
                "source": e.source,
                "event_type": e.event_type,
                "severity_label": e.severity_label,
                "src_ip": e.src_ip,
                "dst_ip": e.dst_ip,
                "dst_port": e.dst_port,
                "user": e.user,
                "host": e.host,
                "process_name": e.process_name,
                "domain": e.domain,
                "action": e.action,
                "is_deception": e.is_deception,
                "raw_reference": e.raw_reference,
            }
            for e in events
        ],
        "twin_containment_options": twin_options,
        "case_graph": kg_svc.get_case_subgraph(case.case_id).model_dump(),
        "latest_investigation": latest_inv_dto,
    }


@router.get("/cases/{case_id}/precision-brief")
def get_case_precision_brief(
    case_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return exact system localization, problem sets, and twin-ranked options for a case."""
    case = session.get(CaseRecord, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found.")
    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    return build_case_precision_brief(session, case, kg=kg)


@router.post("/seed-full-demo")
def seed_full_demo(
    seed: int = 42,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Populate synthetic telemetry, Sigma detections, ML model, KG, and 8-agent reports."""
    return seed_full_demo_flow(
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
    if settings.auto_seed_on_empty:
        ensure_demo_seeded_if_empty(session, model_dir=settings.model_dir)
    event_count = session.execute(select(func.count()).select_from(EventRecord)).scalar_one()

    DetectionEngineService(session).ensure_builtin_rules()
    ThreatIntelService(session).ensure_default_indicators()
    session.commit()

    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    twin = DigitalTwinSimulator()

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
    precision_briefs = {
        c.case_id: build_case_precision_brief(session, c, kg=kg, twin=twin) for c in cases[:10]
    }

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
        "precision_briefs": precision_briefs,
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
