"""Shared pytest fixtures for isolated FastAPI and SQLite testing."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from sentinelx.core.config import Settings
from sentinelx.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated per-test Settings backed by a temporary SQLite file."""
    db_path = tmp_path / "test_sentinelx.db"
    return Settings(
        env="test",
        log_level="WARNING",
        log_json=False,
        database_url=f"sqlite:///{db_path.as_posix()}",
        model_dir=str(tmp_path / "models"),
        jwt_secret_key=SecretStr(secrets.token_urlsafe(48)),
        access_token_expire_minutes=30,
        max_request_bytes=65536,
        max_batch_events=50,
        rate_limit_requests=200,
        rate_limit_window_seconds=60,
        bootstrap_admin_username="admin_test",
        bootstrap_admin_password=SecretStr("AdminTestPass123!"),
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """Yield a TestClient with FastAPI lifespan active."""
    app = create_app(test_settings)
    with TestClient(app) as test_client:
        yield test_client


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/token",
        data={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_headers(client: TestClient) -> dict[str, str]:
    """Auth headers for the bootstrap admin user."""
    return _login(client, "admin_test", "AdminTestPass123!")


@pytest.fixture()
def analyst_headers(client: TestClient, admin_headers: dict[str, str]) -> dict[str, str]:
    """Create an analyst user and return auth headers."""
    resp = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "username": "analyst_test",
            "password": "AnalystPass123!",
            "role": "analyst",
        },
    )
    assert resp.status_code == 201, resp.text
    return _login(client, "analyst_test", "AnalystPass123!")


@pytest.fixture()
def responder_headers(client: TestClient, admin_headers: dict[str, str]) -> dict[str, str]:
    """Create a responder user and return auth headers."""
    resp = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={
            "username": "responder_test",
            "password": "ResponderPass123!",
            "role": "responder",
        },
    )
    assert resp.status_code == 201, resp.text
    return _login(client, "responder_test", "ResponderPass123!")
