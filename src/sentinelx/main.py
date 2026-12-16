"""FastAPI application factory, middleware guardrails, and startup lifecycle."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware

from sentinelx import __version__
from sentinelx.api.audit import router as audit_router
from sentinelx.api.auth import router as auth_router
from sentinelx.api.dashboard import router as dashboard_router
from sentinelx.api.deps import AppContainer, SlidingWindowRateLimiter
from sentinelx.api.detection import router as detection_router
from sentinelx.api.events import router as events_router
from sentinelx.api.health import router as health_router
from sentinelx.api.intelligence import router as intelligence_router
from sentinelx.api.investigation import router as investigation_router
from sentinelx.api.ml import router as ml_router
from sentinelx.api.soar import router as soar_router
from sentinelx.audit.service import AuditService
from sentinelx.core.config import Settings, get_settings
from sentinelx.core.logging import configure_logging, get_logger
from sentinelx.core.security import hash_password
from sentinelx.db.models import User
from sentinelx.db.session import create_db_engine, create_session_factory, init_db

logger = get_logger(__name__)


class SecurityGuardrailsMiddleware(BaseHTTPMiddleware):
    """Enforce request payload size caps and per-client sliding-window rate limits."""

    def __init__(
        self,
        app: FastAPI,
        *,
        max_request_bytes: int,
        rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        super().__init__(app)
        self._max_request_bytes = max_request_bytes
        self._rate_limiter = rate_limiter

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        client_host = request.client.host if request.client else "unknown"
        if not self._rate_limiter.allow(client_host):
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Try again later."},
            )

        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self._max_request_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Request payload exceeds configured size limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )

        body = await request.body()
        if len(body) > self._max_request_bytes:
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": "Request payload exceeds configured size limit."},
            )

        return await call_next(request)


def _bootstrap_admin_if_configured(container: AppContainer) -> None:
    settings = container.settings
    username = settings.bootstrap_admin_username
    password = settings.bootstrap_admin_password
    if not username or password is None:
        return

    raw_password = password.get_secret_value()
    if not raw_password:
        return

    with container.session_factory() as session:
        existing = session.execute(
            select(User).where(User.username == username)
        ).scalar_one_or_none()
        if existing is not None:
            return

        admin = User(
            username=username,
            role="admin",
            password_hash=hash_password(raw_password),
            is_active=True,
        )
        session.add(admin)
        session.flush()
        AuditService(session).record(
            actor="system",
            actor_role="system",
            event_category="auth",
            action="bootstrap_admin_created",
            resource_type="user",
            resource_id=admin.id,
            outcome="success",
            details={"username": username},
        )
        session.commit()
        logger.info("bootstrap_admin_created", username=username)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the SENTINEL-X FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(log_level=cfg.log_level, json_logs=cfg.log_json)

    engine = create_db_engine(cfg.database_url)
    session_factory = create_session_factory(engine)
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )
    container = AppContainer(
        settings=cfg,
        engine=engine,
        session_factory=session_factory,
        rate_limiter=rate_limiter,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        init_db(container.engine)
        _bootstrap_admin_if_configured(container)
        logger.info("sentinelx_started", env=cfg.env, version=__version__)
        try:
            yield
        finally:
            container.engine.dispose()
            logger.info("sentinelx_stopped")

    application = FastAPI(
        title="SENTINEL-X API",
        version=__version__,
        description="Autonomous Cybersecurity Intelligence and Controlled Defense Platform",
        lifespan=lifespan,
    )
    application.state.container = container
    if os.environ.get("VERCEL"):
        init_db(container.engine)
        _bootstrap_admin_if_configured(container)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(
        SecurityGuardrailsMiddleware,
        max_request_bytes=cfg.max_request_bytes,
        rate_limiter=rate_limiter,
    )

    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(events_router)
    application.include_router(audit_router)
    application.include_router(detection_router)
    application.include_router(ml_router)
    application.include_router(investigation_router)
    application.include_router(soar_router)
    application.include_router(intelligence_router)
    application.include_router(dashboard_router)

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    index_file = frontend_dist / "index.html"
    if index_file.is_file():
        assets_dir = frontend_dist / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @application.get("/", include_in_schema=False)
        def serve_react_spa() -> FileResponse:
            return FileResponse(index_file)

    return application


app = create_app()
