"""Phase 5 Digital Twin, Deterministic Policy, Approval, SOAR, and Merkle Anchor APIs."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.audit.merkle import (
    MerkleAnchorOut,
    MerkleAuditAnchorService,
    MerkleInclusionProofOut,
    build_anchor_backend,
)
from sentinelx.core.config import Settings
from sentinelx.db.models import (
    MerkleAnchorRecord,
    ResponseActionRecord,
    ResponseApprovalRecord,
    User,
)
from sentinelx.policy.engine import PolicyEngineService, PolicyEvaluationOut
from sentinelx.soar.adapters import SOARExecutionOut, SOARExecutorService
from sentinelx.twin.simulator import DigitalTwinSimulator, TwinSimulationResult

router = APIRouter(prefix="/api/v1", tags=["soar-twin-policy"])


class TwinSimulateRequest(BaseModel):
    """What-if containment simulation input."""

    action_type: str = Field(..., min_length=1, max_length=64)
    target: str = Field(..., min_length=1, max_length=256)


class PolicyEvaluateRequest(BaseModel):
    """Evaluate a proposed response action against policy + Digital Twin."""

    case_id: str
    action_type: str
    target: str
    rollback_plan: str | None = None


class ApprovalDecisionRequest(BaseModel):
    """Human responder/manager approval or rejection."""

    approved: bool


class SOARExecuteRequest(BaseModel):
    """Execute an approved action in dry-run or lab mode."""

    dry_run: bool = True


@router.get("/twin/snapshot")
def get_twin_snapshot(
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
) -> dict[str, Any]:
    """Return synthetic Digital Twin assets and service dependencies."""
    return DigitalTwinSimulator().snapshot()


@router.post("/twin/simulate", response_model=TwinSimulationResult)
def simulate_twin_response(
    payload: TwinSimulateRequest,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
) -> TwinSimulationResult:
    """Simulate operational blast radius and attack-path disruption."""
    return DigitalTwinSimulator().simulate_response(
        action_type=payload.action_type,
        target=payload.target,
    )


@router.post("/policy/evaluate", response_model=PolicyEvaluationOut)
def evaluate_response_policy(
    payload: PolicyEvaluateRequest,
    current_user: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> PolicyEvaluationOut:
    """Evaluate allow-list and Digital Twin blast radius before response execution."""
    try:
        return PolicyEngineService(session).evaluate_action(
            case_id=payload.case_id,
            action_type=payload.action_type,
            target=payload.target,
            rollback_plan=payload.rollback_plan,
            requested_by=current_user.username,
            actor_role=current_user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/approvals", response_model=list[PolicyEvaluationOut])
def list_approvals(
    status_filter: str | None = Query(default=None, alias="status"),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[PolicyEvaluationOut]:
    """List pending and historical response approvals."""
    stmt = select(ResponseApprovalRecord)
    if status_filter is not None:
        stmt = stmt.where(ResponseApprovalRecord.approval_status == status_filter)
    rows = session.execute(stmt.order_by(ResponseApprovalRecord.created_at.desc())).scalars().all()
    return [PolicyEngineService._to_out(r) for r in rows]


@router.post("/approvals/{approval_id}/decide", response_model=PolicyEvaluationOut)
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    current_user: User = Depends(require_roles("responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> PolicyEvaluationOut:
    """Approve or reject a pending response request (responder/manager/admin only)."""
    try:
        return PolicyEngineService(session).decide_approval(
            approval_id=approval_id,
            approved=payload.approved,
            decided_by=current_user.username,
            actor_role=current_user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/soar/actions", response_model=list[SOARExecutionOut])
def list_soar_actions(
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[SOARExecutionOut]:
    """List executed and rolled-back SOAR actions."""
    rows = (
        session.execute(
            select(ResponseActionRecord).order_by(ResponseActionRecord.executed_at.desc())
        )
        .scalars()
        .all()
    )
    return [SOARExecutorService._to_out(r) for r in rows]


@router.post("/soar/execute/{approval_id}", response_model=SOARExecutionOut)
def execute_soar_action(
    approval_id: str,
    payload: SOARExecuteRequest,
    current_user: User = Depends(require_roles("responder", "admin")),
    session: Session = Depends(get_db),
) -> SOARExecutionOut:
    """Execute a policy-approved, allow-listed SOAR action."""
    try:
        return SOARExecutorService(session).execute_approved(
            approval_id=approval_id,
            executor=current_user.username,
            actor_role=current_user.role,
            dry_run=payload.dry_run,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/soar/rollback/{action_id}", response_model=SOARExecutionOut)
def rollback_soar_action(
    action_id: str,
    current_user: User = Depends(require_roles("responder", "admin")),
    session: Session = Depends(get_db),
) -> SOARExecutionOut:
    """Roll back a previously executed SOAR containment action."""
    try:
        return SOARExecutorService(session).rollback_action(
            action_id=action_id,
            actor=current_user.username,
            actor_role=current_user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/audit/merkle/anchor", response_model=MerkleAnchorOut)
def create_merkle_anchor(
    _: User = Depends(require_roles("manager", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> MerkleAnchorOut:
    """Create a Merkle-root batch anchor over un-anchored audit log entries."""
    try:
        backend = build_anchor_backend(settings)
        return MerkleAuditAnchorService(session, backend=backend).create_anchor()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"External anchor backend failed: {exc}",
        ) from exc


@router.get("/audit/merkle/anchors", response_model=list[MerkleAnchorOut])
def list_merkle_anchors(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[MerkleAnchorOut]:
    """List recorded Merkle/blockchain batch anchors."""
    rows = (
        session.execute(select(MerkleAnchorRecord).order_by(MerkleAnchorRecord.to_seq.desc()))
        .scalars()
        .all()
    )
    return [
        MerkleAnchorOut(
            anchor_id=r.anchor_id,
            from_seq=r.from_seq,
            to_seq=r.to_seq,
            record_count=r.record_count,
            merkle_root=r.merkle_root,
            anchor_backend=r.anchor_backend,
            anchor_proof=r.anchor_proof,
            verified=True,
        )
        for r in rows
    ]


@router.get("/audit/merkle/verify/{anchor_id}", response_model=MerkleAnchorOut)
def verify_merkle_anchor(
    anchor_id: str,
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> MerkleAnchorOut:
    """Verify a stored Merkle anchor against underlying audit records."""
    backend = build_anchor_backend(settings)
    try:
        return MerkleAuditAnchorService(session, backend=backend).verify_anchor(anchor_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/audit/merkle/proof/{seq}", response_model=MerkleInclusionProofOut)
def get_merkle_inclusion_proof(
    seq: int,
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> MerkleInclusionProofOut:
    """Generate and verify a Merkle inclusion proof for a single audit sequence number."""
    backend = build_anchor_backend(settings)
    try:
        return MerkleAuditAnchorService(session, backend=backend).get_inclusion_proof(seq)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
