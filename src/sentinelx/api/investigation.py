"""Phase 4 Knowledge Graph and Multi-Agent Investigation API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.agents.orchestrator import AgentOrchestrator
from sentinelx.agents.schemas import InvestigationReportOut
from sentinelx.api.deps import get_db, require_roles
from sentinelx.db.models import AgentRunRecord, InvestigationReportRecord, User
from sentinelx.graph.service import GraphPath, GraphSummary, KnowledgeGraphService, RiskyAssetRank

router = APIRouter(prefix="/api/v1", tags=["investigation-and-graph"])


@router.post("/graph/sync")
def sync_knowledge_graph(
    _: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> dict[str, int]:
    """Synchronize Knowledge Graph nodes and edges from stored telemetry and cases."""
    nodes, edges = KnowledgeGraphService(session).sync_from_database()
    return {"nodes": nodes, "edges": edges}


@router.get("/graph/cases/{case_id}", response_model=GraphSummary)
def get_case_graph(
    case_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> GraphSummary:
    """Return Knowledge Graph neighborhood and shared suspicious entities for a case."""
    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    return kg.get_case_subgraph(case_id)


@router.get("/graph/full", response_model=GraphSummary)
def get_full_environment_graph(
    max_nodes: int = Query(default=120, ge=10, le=300),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> GraphSummary:
    """Return full environment Knowledge Graph with grounded evidence references."""
    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    return kg.get_full_graph(max_nodes=max_nodes)


@router.get("/graph/paths", response_model=list[GraphPath])
def find_graph_paths(
    source: str = Query(..., min_length=1),
    target: str = Query(..., min_length=1),
    max_hops: int = Query(default=5, ge=1, le=8),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[GraphPath]:
    """Reconstruct relationship/attack paths between two entities."""
    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    return kg.find_paths(source, target, max_hops=max_hops)


@router.get("/graph/risky-assets", response_model=list[RiskyAssetRank])
def list_risky_assets(
    top_n: int = Query(default=10, ge=1, le=50),
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[RiskyAssetRank]:
    """Rank entities by graph centrality and connected alerts."""
    kg = KnowledgeGraphService(session)
    kg.sync_from_database()
    return kg.rank_risky_assets(top_n=top_n)


@router.post("/investigations/run/{case_id}", response_model=InvestigationReportOut)
def run_case_investigation(
    case_id: str,
    force_full: bool = Query(default=False),
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> InvestigationReportOut:
    """Run deterministic multi-agent investigation with evidence verification on a case."""
    orchestrator = AgentOrchestrator(session)
    try:
        return orchestrator.investigate_case(
            case_id,
            actor=current_user.username,
            actor_role=current_user.role,
            force_full=force_full,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/investigations/{case_id}", response_model=list[InvestigationReportOut])
def get_case_investigations(
    case_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[InvestigationReportOut]:
    """Retrieve stored investigation reports and agent runs for a case."""
    reports = (
        session.execute(
            select(InvestigationReportRecord)
            .where(InvestigationReportRecord.case_id == case_id)
            .order_by(InvestigationReportRecord.created_at.desc())
        )
        .scalars()
        .all()
    )
    runs = (
        session.execute(
            select(AgentRunRecord)
            .where(AgentRunRecord.case_id == case_id)
            .order_by(AgentRunRecord.created_at.asc())
        )
        .scalars()
        .all()
    )
    run_dtos = [
        {
            "run_id": r.run_id,
            "agent_name": r.agent_name,
            "execution_state": r.execution_state,
            "duration_ms": r.duration_ms,
            "confidence": r.confidence,
            "uncertainty": r.uncertainty,
        }
        for r in runs
    ]
    return [
        InvestigationReportOut(
            report_id=rep.report_id,
            case_id=rep.case_id,
            routing_tier=rep.routing_tier,
            executive_summary=rep.executive_summary,
            timeline=rep.timeline,
            hypotheses=rep.hypotheses,
            conclusions=rep.conclusions,
            verified_claim_count=rep.verified_claim_count,
            rejected_claim_count=rep.rejected_claim_count,
            missing_evidence=rep.missing_evidence,
            recommended_actions=rep.recommended_actions,
            risk_score=rep.risk_score,
            risk_breakdown=rep.risk_breakdown,
            escalated_to_human=rep.escalated_to_human,
            agent_runs=run_dtos,
        )
        for rep in reports
    ]
