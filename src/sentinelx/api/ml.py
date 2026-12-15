"""Phase 3 ML Intelligence API endpoints: training, scoring, registry, drift."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_db, get_settings_dep, require_roles
from sentinelx.core.config import Settings
from sentinelx.db.models import MLModelVersionRecord, User
from sentinelx.ml.pipeline import (
    DriftReport,
    MLIntelligenceService,
    MLScoreResult,
    TrainingReport,
)

router = APIRouter(prefix="/api/v1/ml", tags=["ml"])


class MLTrainRequest(BaseModel):
    """Training request payload."""

    model_name: str = "sentinelx-flow-rf"


class MLScoreRequest(BaseModel):
    """Scoring request payload."""

    event_ids: list[str] | None = None
    create_detections: bool = True


class MLModelOut(BaseModel):
    """Registered ML model version summary."""

    model_config = ConfigDict(from_attributes=True)

    model_id: str
    model_name: str
    model_type: str
    version: int
    threshold: float
    metrics: dict[str, Any]
    feature_names: list[str]
    status: str
    created_at: datetime


@router.post("/train", response_model=TrainingReport, status_code=status.HTTP_201_CREATED)
def train_model(
    payload: MLTrainRequest,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> TrainingReport:
    """Train and register a versioned RF + IsolationForest model with holdout metrics."""
    service = MLIntelligenceService(session, model_dir=settings.model_dir)
    try:
        return service.train_and_register(
            model_name=payload.model_name,
            actor=current_user.username,
            actor_role=current_user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/score", response_model=list[MLScoreResult])
def score_events(
    payload: MLScoreRequest,
    current_user: User = Depends(require_roles("analyst", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> list[MLScoreResult]:
    """Score events using the active ML model and return SHAP attributions."""
    service = MLIntelligenceService(session, model_dir=settings.model_dir)
    try:
        return service.score_events(
            event_ids=payload.event_ids,
            create_detections=payload.create_detections,
            actor=current_user.username,
            actor_role=current_user.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/models", response_model=list[MLModelOut])
def list_models(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
) -> list[MLModelVersionRecord]:
    """List registered ML model versions."""
    return list(
        session.execute(
            select(MLModelVersionRecord).order_by(MLModelVersionRecord.created_at.desc())
        )
        .scalars()
        .all()
    )


@router.get("/drift", response_model=DriftReport)
def check_model_drift(
    _: User = Depends(require_roles("analyst", "manager", "admin")),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> DriftReport:
    """Evaluate PSI feature drift against the active model training baseline."""
    service = MLIntelligenceService(session, model_dir=settings.model_dir)
    try:
        return service.check_drift()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
