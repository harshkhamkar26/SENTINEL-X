"""Shared FastAPI dependencies, container state, rate limiter, and RBAC checks."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Generator
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from sentinelx.core.config import Settings
from sentinelx.core.security import RoleName, decode_access_token
from sentinelx.db.demo_seed import ensure_demo_seeded_if_empty
from sentinelx.db.models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True


@dataclass
class AppContainer:
    """Application-scoped runtime dependencies stored on FastAPI app.state."""

    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    rate_limiter: SlidingWindowRateLimiter


def get_container(request: Request) -> AppContainer:
    """Retrieve the application dependency container."""
    return request.app.state.container


def get_settings_dep(container: AppContainer = Depends(get_container)) -> Settings:
    """Dependency returning runtime settings."""
    return container.settings


def get_db(container: AppContainer = Depends(get_container)) -> Generator[Session, None, None]:
    """Provide a scoped SQLAlchemy session."""
    session = container.session_factory()
    try:
        if container.settings.auto_seed_on_empty:
            ensure_demo_seeded_if_empty(session, model_dir=container.settings.model_dir)
        yield session
    finally:
        session.close()


def get_current_user(
    token: str = Depends(oauth2_scheme),
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> User:
    """Validate Bearer JWT and return the active authenticated user."""
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate authentication credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(
            token,
            secret_key=settings.jwt_secret_key.get_secret_value(),
            algorithm=settings.jwt_algorithm,
        )
    except (jwt.PyJWTError, ValueError) as exc:
        raise credentials_error from exc

    user = session.execute(select(User).where(User.username == payload.sub)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise credentials_error
    return user


def require_roles(*allowed_roles: RoleName) -> Callable[[User], User]:
    """Return a dependency enforcing that the authenticated user has an allowed role."""
    allowed = frozenset(allowed_roles)

    def _dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized for this operation.",
            )
        return current_user

    return _dependency
