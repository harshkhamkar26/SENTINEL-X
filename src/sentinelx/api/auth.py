"""Authentication and RBAC user-management endpoints."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.api.deps import get_current_user, get_db, get_settings_dep, require_roles
from sentinelx.audit.service import AuditService
from sentinelx.core.config import Settings
from sentinelx.core.security import RoleName, create_access_token, hash_password, verify_password
from sentinelx.db.models import User

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class TokenResponse(BaseModel):
    """Bearer JWT response."""

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    role: RoleName


class UserCreateRequest(BaseModel):
    """Admin user provisioning request."""

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(..., min_length=8, max_length=128)
    role: RoleName = "analyst"


class UserOut(BaseModel):
    """Public user representation (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    role: RoleName
    is_active: bool
    created_at: datetime


@router.post("/token", response_model=TokenResponse)
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> TokenResponse:
    """Authenticate credentials and issue a signed JWT token."""
    audit = AuditService(session)
    user = session.execute(
        select(User).where(User.username == form_data.username)
    ).scalar_one_or_none()

    if (
        user is None
        or not user.is_active
        or not verify_password(form_data.password, user.password_hash)
    ):
        audit.record(
            actor=form_data.username,
            actor_role="anonymous",
            event_category="auth",
            action="login_failed",
            resource_type="user",
            resource_id=form_data.username,
            outcome="denied",
        )
        session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(
        subject=user.username,
        role=user.role,  # type: ignore[arg-type]
        secret_key=settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
        expire_minutes=settings.access_token_expire_minutes,
    )
    audit.record(
        actor=user.username,
        actor_role=user.role,
        event_category="auth",
        action="login_success",
        resource_type="user",
        resource_id=user.id,
        outcome="success",
    )
    session.commit()
    return TokenResponse(access_token=token, role=user.role)  # type: ignore[arg-type]


@router.get("/me", response_model=UserOut)
def read_current_user(current_user: User = Depends(get_current_user)) -> User:
    """Return the authenticated user's profile."""
    return current_user


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    current_user: User = Depends(require_roles("admin")),
    session: Session = Depends(get_db),
) -> User:
    """Create a new platform user (admin only)."""
    existing = session.execute(
        select(User).where(User.username == payload.username)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{payload.username}' already exists.",
        )

    user = User(
        username=payload.username,
        role=payload.role,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    session.add(user)
    session.flush()

    AuditService(session).record(
        actor=current_user.username,
        actor_role=current_user.role,
        event_category="auth",
        action="user_created",
        resource_type="user",
        resource_id=user.id,
        outcome="success",
        details={"username": user.username, "role": user.role},
    )
    session.commit()
    session.refresh(user)
    return user
