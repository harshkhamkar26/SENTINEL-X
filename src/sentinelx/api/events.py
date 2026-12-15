"""Security event ingestion, query, and quarantine endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.core.config import Settings
from sentinelx.db.models import EventRecord, QuarantinedEvent, User
from sentinelx.ingestion.normalizer import IngestionService
from sentinelx.schemas.events import (
    CanonicalEvent,
    EventIngestResponse,
    EventListResponse,
    QuarantinedEventOut,
)
from sentinelx.synthetic.generator import SyntheticEventGenerator

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.post("/ingest", response_model=EventIngestResponse, status_code=status.HTTP_200_OK)
def ingest_events(
    payload: dict[str, Any] | list[Any] = Body(...),
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> EventIngestResponse:
    """Ingest a single raw event or batch, normalizing and quarantining invalid items."""
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict) and "events" in payload and isinstance(payload["events"], list):
        items = payload["events"]
    else:
        items = [payload]

    if not items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Event batch cannot be empty.",
        )
    if len(items) > settings.max_batch_events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch exceeds maximum allowed size of {settings.max_batch_events} events.",
        )

    service = IngestionService(session)
    return service.ingest_batch(
        items,
        actor=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/seed-synthetic", response_model=EventIngestResponse)
def seed_synthetic_events(
    seed: int = Query(default=42, ge=1, le=100000),
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> EventIngestResponse:
    """Ingest a deterministic multi-scenario synthetic telemetry suite for demo/testing."""
    items = SyntheticEventGenerator(seed=seed).generate_mixed_suite()
    return IngestionService(session).ingest_batch(
        items,
        actor=current_user.username,
        actor_role=current_user.role,
    )


@router.get("", response_model=EventListResponse)
def list_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    source_type: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    severity: int | None = Query(default=None, ge=0, le=6),
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    is_deception: bool | None = Query(default=None),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> EventListResponse:
    """Query normalized security events with optional filtering."""
    stmt = select(EventRecord)
    count_stmt = select(func.count()).select_from(EventRecord)

    filters = []
    if source_type is not None:
        filters.append(EventRecord.source_type == source_type.lower())
    if event_type is not None:
        filters.append(EventRecord.event_type == event_type.lower())
    if severity is not None:
        filters.append(EventRecord.severity == severity)
    if src_ip is not None:
        filters.append(EventRecord.src_ip == src_ip)
    if dst_ip is not None:
        filters.append(EventRecord.dst_ip == dst_ip)
    if is_deception is not None:
        filters.append(EventRecord.is_deception == is_deception)

    for condition in filters:
        stmt = stmt.where(condition)
        count_stmt = count_stmt.where(condition)

    total = session.execute(count_stmt).scalar_one()
    rows = (
        session.execute(stmt.order_by(EventRecord.timestamp.desc()).limit(limit).offset(offset))
        .scalars()
        .all()
    )
    items = [CanonicalEvent.model_validate(row) for row in rows]
    return EventListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get("/quarantine", response_model=list[QuarantinedEventOut])
def list_quarantined_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> list[QuarantinedEvent]:
    """List malformed or invalid payloads routed to quarantine."""
    return list(
        session.execute(
            select(QuarantinedEvent)
            .order_by(QuarantinedEvent.received_at.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )


@router.get("/{event_id}", response_model=CanonicalEvent)
def get_event(
    event_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> CanonicalEvent:
    """Retrieve a single canonical event by event_id."""
    record = session.execute(
        select(EventRecord).where(EventRecord.event_id == event_id)
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event '{event_id}' not found.",
        )
    return CanonicalEvent.model_validate(record)
