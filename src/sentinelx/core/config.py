"""Environment-driven application configuration with fail-closed security checks."""

from __future__ import annotations

import os
import secrets
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_PREFIXES = ("CHANGE_ME", "REPLACE_ME", "EXAMPLE", "SECRET")


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables or `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINELX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SENTINEL-X"
    env: Literal["development", "test", "staging", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_json: bool = True

    database_url: str = "sqlite:///./sentinelx.db"
    model_dir: str = "artifacts/models"

    jwt_secret_key: SecretStr = Field(default_factory=lambda: SecretStr(secrets.token_urlsafe(48)))
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=60, ge=5, le=1440)

    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    max_batch_events: int = Field(default=500, ge=1, le=5000)
    rate_limit_requests: int = Field(default=120, ge=1, le=10000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)

    bootstrap_admin_username: str | None = None
    bootstrap_admin_password: SecretStr | None = None
    auto_seed_on_empty: bool = False

    anchor_backend: Literal["local_hmac", "file_ledger", "evm_rpc"] = "local_hmac"
    anchor_ledger_path: str = "artifacts/audit_ledger.jsonl"
    blockchain_rpc_url: str | None = None
    blockchain_contract_address: str | None = None
    blockchain_chain_id: int = 11155111  # Sepolia default when EVM anchoring enabled

    @model_validator(mode="after")
    def _validate_security_boundaries(self) -> Settings:
        if os.environ.get("VERCEL"):
            vercel_tmp = Path(tempfile.gettempdir()) / "sentinelx"
            vercel_tmp.mkdir(parents=True, exist_ok=True)
            if "database_url" not in self.model_fields_set:
                self.database_url = f"sqlite:///{(vercel_tmp / 'sentinelx.db').as_posix()}"
            if "model_dir" not in self.model_fields_set:
                self.model_dir = (vercel_tmp / "models").as_posix()
            if "anchor_ledger_path" not in self.model_fields_set:
                self.anchor_ledger_path = (vercel_tmp / "audit_ledger.jsonl").as_posix()

        secret_value = self.jwt_secret_key.get_secret_value()
        if len(secret_value) < 32:
            raise ValueError("SENTINELX_JWT_SECRET_KEY must be at least 32 characters long.")

        if self.env in {"staging", "production"}:
            if any(secret_value.upper().startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
                raise ValueError(
                    "Placeholder SENTINELX_JWT_SECRET_KEY is not allowed in staging/production."
                )
            if "jwt_secret_key" not in self.model_fields_set:
                raise ValueError(
                    "SENTINELX_JWT_SECRET_KEY must be explicitly configured in staging/production."
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
