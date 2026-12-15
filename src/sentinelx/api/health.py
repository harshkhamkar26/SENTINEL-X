"""Health and readiness endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from sentinelx import __version__
from sentinelx.api.deps import get_db, get_settings_dep
from sentinelx.core.config import Settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> JSONResponse:
    """Verify service health and database connectivity."""
    try:
        session.execute(text("SELECT 1"))
        db_status = "connected"
        http_status = status.HTTP_200_OK
    except Exception:
        db_status = "unavailable"
        http_status = status.HTTP_503_SERVICE_UNAVAILABLE

    return JSONResponse(
        status_code=http_status,
        content={
            "status": "ok" if db_status == "connected" else "degraded",
            "service": settings.app_name,
            "version": __version__,
            "env": settings.env,
            "database": db_status,
            "timestamp": datetime.now(UTC).isoformat(),
        },
    )
