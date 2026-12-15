"""Unit tests for configuration guardrails and secret-redacting structured logging."""

from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from sentinelx.core.config import Settings
from sentinelx.core.logging import redact_sensitive_fields


def test_short_jwt_secret_is_rejected() -> None:
    with pytest.raises(ValidationError, match="at least 32 characters"):
        Settings(env="development", jwt_secret_key=SecretStr("too_short_secret"))


def test_production_requires_explicit_non_placeholder_secret() -> None:
    with pytest.raises(ValidationError, match="explicitly configured"):
        Settings(env="production")

    with pytest.raises(ValidationError, match="Placeholder"):
        Settings(
            env="production",
            jwt_secret_key=SecretStr("CHANGE_ME_PLACEHOLDER_SECRET_VALUE_123456"),
        )


def test_redact_sensitive_fields_masks_nested_secrets() -> None:
    payload = {
        "event": "auth_attempt",
        "username": "alice",
        "password": "my-secret-password",
        "nested": {
            "api_key": "sk-live-123",
            "safe_field": "ok",
        },
        "tokens": ["tok-1", "tok-2"],
        "items": [{"api_key": "secret-2", "name": "sensor"}],
    }
    redacted = redact_sensitive_fields(None, "info", dict(payload))
    assert redacted["username"] == "alice"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert redacted["nested"]["safe_field"] == "ok"
    assert redacted["tokens"] == "[REDACTED]"
    assert redacted["items"] == [{"api_key": "[REDACTED]", "name": "sensor"}]
