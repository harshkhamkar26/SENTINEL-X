"""Phase 2 SIEM Core API endpoints: upload, Sigma rules, detection, alerts, cases, feedback."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.audit.service import AuditService
from sentinelx.core.config import Settings
from sentinelx.db.models import (
    AlertRecord,
    AnalystFeedbackRecord,
    CaseRecord,
    DetectionRecord,
    DetectionRuleRecord,
    EvidenceRecord,
    User,
)
from sentinelx.detection.engine import DetectionEngineService, DetectionRunSummary
from sentinelx.ingestion.adapters import parse_csv_events, parse_json_events, parse_zeek_log
from sentinelx.ingestion.normalizer import IngestionService
from sentinelx.schemas.events import EventIngestResponse

router = APIRouter(prefix="/api/v1", tags=["siem"])


class TelemetryUploadRequest(BaseModel):
    """Multi-format telemetry ingestion payload."""

    format: Literal["json", "csv", "zeek"]
    content: str = Field(..., min_length=1)
    source_name: str = Field(default="upload_adapter", max_length=128)
    run_detection: bool = True


class TelemetryUploadResponse(BaseModel):
    """Combined ingestion and optional detection result."""

    ingest: EventIngestResponse
    detection: DetectionRunSummary | None = None


class SigmaRuleCreateRequest(BaseModel):
    """Register or update a Sigma YAML rule."""

    yaml_content: str = Field(..., min_length=10)
    enabled: bool = True


class SigmaRuleOut(BaseModel):
    """Serialized Sigma detection rule."""

    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    title: str
    status: str
    level: str
    author: str
    description: str
    mitre_techniques: list[str]
    enabled: bool
    version: int


class DetectionOut(BaseModel):
    """Serialized detection record."""

    model_config = ConfigDict(from_attributes=True)

    detection_id: str
    event_id: str
    rule_id: str
    rule_title: str
    detector_type: str
    score: float
    confidence: float
    severity_label: str
    mitre_techniques: list[str]
    matched_fields: dict[str, Any]
    status: str
    created_at: datetime


class AlertOut(BaseModel):
    """Serialized correlated alert."""

    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    title: str
    severity_label: str
    severity_id: int
    confidence: float
    status: str
    case_id: str | None
    entity_summary: dict[str, Any]
    mitre_techniques: list[str]
    detection_count: int
    created_at: datetime


class AlertFeedbackRequest(BaseModel):
    """Analyst feedback on an alert for controlled detection improvement."""

    verdict: Literal["true_positive", "false_positive", "false_negative"]
    rule_id: str | None = None
    notes: str = Field(default="", max_length=1000)


class AlertFeedbackOut(BaseModel):
    """Persisted analyst feedback record."""

    model_config = ConfigDict(from_attributes=True)

    feedback_id: str
    alert_id: str
    rule_id: str | None
    verdict: str
    notes: str
    analyst: str
    created_at: datetime


class CaseOut(BaseModel):
    """Serialized investigation case."""

    model_config = ConfigDict(from_attributes=True)

    case_id: str
    title: str
    status: str
    priority: str
    severity_label: str
    risk_score: float
    alert_count: int
    mitre_techniques: list[str]
    assigned_to: str | None
    summary: str
    opened_at: datetime
    updated_at: datetime


class CasePatchRequest(BaseModel):
    """Update case status, priority, or assignee."""

    status: Literal["open", "investigating", "contained", "closed", "false_positive"] | None = None
    priority: Literal["informational", "low", "medium", "high", "critical"] | None = None
    assigned_to: str | None = Field(default=None, max_length=64)


class EvidenceOut(BaseModel):
    """Provenance-linked case evidence record."""

    model_config = ConfigDict(from_attributes=True)

    evidence_id: str
    case_id: str
    event_id: str | None
    detection_id: str | None
    evidence_type: str
    summary: str
    source: str
    raw_reference: str
    verified: bool
    created_at: datetime


@router.post("/ingestion/upload", response_model=TelemetryUploadResponse)
def upload_telemetry(
    payload: TelemetryUploadRequest,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> TelemetryUploadResponse:
    """Ingest CSV, JSON/NDJSON, or Zeek logs and optionally run detection."""
    if payload.format == "json":
        items = parse_json_events(payload.content)
    elif payload.format == "csv":
        items = parse_csv_events(payload.content, default_source=payload.source_name)
    else:
        items = parse_zeek_log(payload.content, log_name=payload.source_name)

    if not items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No parseable telemetry records found.",
        )
    if len(items) > settings.max_batch_events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Upload exceeds max batch limit of {settings.max_batch_events}.",
        )

    ingest_res = IngestionService(session).ingest_batch(
        items,
        actor=current_user.username,
        actor_role=current_user.role,
    )
    detection_res: DetectionRunSummary | None = None
    if payload.run_detection:
        accepted_ids = [
            r.event_id for r in ingest_res.results if r.event_id and r.status == "accepted"
        ]
        if accepted_ids:
            detection_res = DetectionEngineService(session).run_detection(
                event_ids=accepted_ids,
                actor=current_user.username,
                actor_role=current_user.role,
            )
    return TelemetryUploadResponse(ingest=ingest_res, detection=detection_res)


@router.get("/rules", response_model=list[SigmaRuleOut])
def list_rules(
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[DetectionRuleRecord]:
    """List registered Sigma-compatible detection rules."""
    service = DetectionEngineService(session)
    service.ensure_builtin_rules()
    session.commit()
    return list(
        session.execute(select(DetectionRuleRecord).order_by(DetectionRuleRecord.rule_id.asc()))
        .scalars()
        .all()
    )


@router.post("/rules", response_model=SigmaRuleOut, status_code=status.HTTP_201_CREATED)
def register_rule(
    payload: SigmaRuleCreateRequest,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> DetectionRuleRecord:
    """Register or version-bump a Sigma YAML detection rule."""
    try:
        return DetectionEngineService(session).register_sigma_rule(
            payload.yaml_content,
            actor=current_user.username,
            actor_role=current_user.role,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc


@router.post("/detection/run", response_model=DetectionRunSummary)
def trigger_detection(
    event_ids: list[str] | None = None,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
) -> DetectionRunSummary:
    """Run Sigma rules and correlation across stored events."""
    return DetectionEngineService(session).run_detection(
        event_ids=event_ids,
        actor=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/detections", response_model=list[DetectionOut])
def list_detections(
    limit: int = Query(default=100, ge=1, le=500),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[DetectionRecord]:
    """List detections ordered by creation time."""
    return list(
        session.execute(
            select(DetectionRecord).order_by(DetectionRecord.created_at.desc()).limit(limit)
        )
        .scalars()
        .all()
    )


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[AlertRecord]:
    """List correlated security alerts."""
    stmt = select(AlertRecord)
    if status_filter is not None:
        stmt = stmt.where(AlertRecord.status == status_filter)
    return list(
        session.execute(stmt.order_by(AlertRecord.created_at.desc()).limit(limit)).scalars().all()
    )


@router.post("/alerts/{alert_id}/feedback", response_model=AlertFeedbackOut)
def submit_alert_feedback(
    alert_id: str,
    payload: AlertFeedbackRequest,
    current_user: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> AnalystFeedbackRecord:
    """Record analyst verdict feedback on an alert."""
    alert = session.get(AlertRecord, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")

    fb = AnalystFeedbackRecord(
        alert_id=alert_id,
        rule_id=payload.rule_id,
        verdict=payload.verdict,
        notes=payload.notes,
        analyst=current_user.username,
    )
    if payload.verdict == "false_positive":
        alert.status = "false_positive"
    elif payload.verdict == "true_positive" and alert.status == "open":
        alert.status = "triaged"

    session.add(fb)
    session.flush()
    AuditService(session).record(
        actor=current_user.username,
        actor_role=current_user.role,
        event_category="feedback",
        action="alert_feedback_recorded",
        resource_type="alert",
        resource_id=alert_id,
        outcome="success",
        details={"verdict": payload.verdict, "rule_id": payload.rule_id},
    )
    session.commit()
    session.refresh(fb)
    return fb


@router.get("/cases", response_model=list[CaseOut])
def list_cases(
    status_filter: str | None = Query(default=None, alias="status"),
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[CaseRecord]:
    """List investigation cases."""
    stmt = select(CaseRecord)
    if status_filter is not None:
        stmt = stmt.where(CaseRecord.status == status_filter)
    return list(session.execute(stmt.order_by(CaseRecord.opened_at.desc())).scalars().all())


@router.get("/cases/{case_id}", response_model=CaseOut)
def get_case(
    case_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> CaseRecord:
    """Retrieve a single investigation case."""
    case = session.get(CaseRecord, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found.")
    return case


@router.patch("/cases/{case_id}", response_model=CaseOut)
def update_case(
    case_id: str,
    payload: CasePatchRequest,
    current_user: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> CaseRecord:
    """Update case lifecycle state, priority, or assignee."""
    case = session.get(CaseRecord, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found.")
    if payload.status is not None:
        case.status = payload.status
    if payload.priority is not None:
        case.priority = payload.priority
    if payload.assigned_to is not None:
        case.assigned_to = payload.assigned_to
    session.flush()
    AuditService(session).record(
        actor=current_user.username,
        actor_role=current_user.role,
        event_category="case",
        action="case_updated",
        resource_type="case",
        resource_id=case_id,
        outcome="success",
        details=payload.model_dump(exclude_none=True),
    )
    session.commit()
    session.refresh(case)
    return case


@router.get("/cases/{case_id}/evidence", response_model=list[EvidenceOut])
def list_case_evidence(
    case_id: str,
    _: User = Depends(require_roles("analyst", "responder", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[EvidenceRecord]:
    """List provenance-linked evidence for a case."""
    if session.get(CaseRecord, case_id) is None:
        raise HTTPException(status_code=404, detail=f"Case '{case_id}' not found.")
    return list(
        session.execute(
            select(EvidenceRecord)
            .where(EvidenceRecord.case_id == case_id)
            .order_by(EvidenceRecord.created_at.asc())
        )
        .scalars()
        .all()
    )
