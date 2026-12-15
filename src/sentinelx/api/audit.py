"""Tamper-evident audit log query and chain verification endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, require_roles
from sentinelx.audit.service import AuditChainVerificationResult, AuditService
from sentinelx.db.models import AuditLogRecord, User

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


class AuditLogOut(BaseModel):
    """Serialized hash-chained audit record."""

    model_config = ConfigDict(from_attributes=True)

    seq: int
    audit_id: str
    timestamp: datetime
    actor: str
    actor_role: str
    event_category: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    payload_hash: str
    entry_hash: str


@router.get("", response_model=list[AuditLogOut])
def list_audit_records(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    event_category: str | None = Query(default=None),
    actor: str | None = Query(default=None),
    action: str | None = Query(default=None),
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[AuditLogRecord]:
    """Query append-only audit records in reverse sequence order."""
    stmt = select(AuditLogRecord)
    if event_category is not None:
        stmt = stmt.where(AuditLogRecord.event_category == event_category)
    if actor is not None:
        stmt = stmt.where(AuditLogRecord.actor == actor)
    if action is not None:
        stmt = stmt.where(AuditLogRecord.action == action)

    return list(
        session.execute(stmt.order_by(AuditLogRecord.seq.desc()).limit(limit).offset(offset))
        .scalars()
        .all()
    )


@router.get("/verify", response_model=AuditChainVerificationResult)
def verify_audit_chain(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> AuditChainVerificationResult:
    """Verify cryptographic hash-chain integrity across the entire audit log."""
    return AuditService(session).verify_chain()
