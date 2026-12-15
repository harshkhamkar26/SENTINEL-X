"""Pydantic schemas and OCSF mappings for canonical security events."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class OCSFSeverity(IntEnum):
    """OCSF standardized severity levels (0-6)."""

    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


SEVERITY_TO_LABEL: dict[int, str] = {
    OCSFSeverity.UNKNOWN: "unknown",
    OCSFSeverity.INFORMATIONAL: "informational",
    OCSFSeverity.LOW: "low",
    OCSFSeverity.MEDIUM: "medium",
    OCSFSeverity.HIGH: "high",
    OCSFSeverity.CRITICAL: "critical",
    OCSFSeverity.FATAL: "fatal",
}

LABEL_TO_SEVERITY: dict[str, int] = {
    "unknown": OCSFSeverity.UNKNOWN,
    "info": OCSFSeverity.INFORMATIONAL,
    "informational": OCSFSeverity.INFORMATIONAL,
    "low": OCSFSeverity.LOW,
    "medium": OCSFSeverity.MEDIUM,
    "med": OCSFSeverity.MEDIUM,
    "high": OCSFSeverity.HIGH,
    "critical": OCSFSeverity.CRITICAL,
    "crit": OCSFSeverity.CRITICAL,
    "fatal": OCSFSeverity.FATAL,
}

# Mapping from event_type -> (ocsf_class_uid, ocsf_category_uid, ocsf_activity_id)
OCSF_EVENT_TYPE_MAP: dict[str, tuple[int, int, int]] = {
    "network_flow": (4001, 4, 6),
    "port_scan": (4001, 4, 5),
    "c2_beacon": (4001, 4, 6),
    "http_request": (4002, 4, 1),
    "dns_query": (4003, 4, 1),
    "auth_success": (3002, 3, 1),
    "auth_failure": (3002, 3, 2),
    "brute_force": (3002, 3, 2),
    "process_exec": (1007, 1, 1),
    "canary_access": (2001, 2, 1),
    "deception_hit": (2001, 2, 1),
    "security_finding": (2001, 2, 1),
}

DEFAULT_OCSF_CLASS = (2001, 2, 99)


def resolve_ocsf_classification(event_type: str) -> tuple[int, int, int]:
    """Return (class_uid, category_uid, activity_id) for an event_type."""
    return OCSF_EVENT_TYPE_MAP.get(event_type.strip().lower(), DEFAULT_OCSF_CLASS)


def normalize_severity(raw_severity: int | str) -> tuple[int, str]:
    """Normalize integer or string severity into (OCSF severity_id 0-6, label)."""
    if isinstance(raw_severity, bool):
        raise ValueError("Boolean is not a valid severity.")
    if isinstance(raw_severity, int):
        if raw_severity < 0 or raw_severity > 6:
            raise ValueError("Integer severity must be within OCSF range 0..6.")
        return raw_severity, SEVERITY_TO_LABEL[raw_severity]
    cleaned = raw_severity.strip().lower()
    if cleaned.isdigit():
        num = int(cleaned)
        if 0 <= num <= 6:
            return num, SEVERITY_TO_LABEL[num]
    if cleaned in LABEL_TO_SEVERITY:
        sev_id = LABEL_TO_SEVERITY[cleaned]
        return sev_id, SEVERITY_TO_LABEL[sev_id]
    raise ValueError(f"Unsupported severity value: {raw_severity!r}")


class RawEventInput(BaseModel):
    """Input schema for untrusted security telemetry prior to normalization."""

    model_config = ConfigDict(extra="allow")

    event_id: str | None = Field(default=None, max_length=64)
    timestamp: datetime
    source: str = Field(..., min_length=1, max_length=128)
    source_type: str = Field(..., min_length=1, max_length=64)
    event_type: str = Field(..., min_length=1, max_length=128)
    severity: int | str = Field(default=OCSFSeverity.INFORMATIONAL)

    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)

    user: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=128)
    process_name: str | None = Field(default=None, max_length=256)
    domain: str | None = Field(default=None, max_length=256)
    file_hash: str | None = Field(default=None, max_length=128)
    asset_id: str | None = Field(default=None, max_length=128)

    action: str = Field(default="observed", min_length=1, max_length=64)
    raw_reference: str | None = Field(default=None, max_length=256)
    labels: list[str] = Field(default_factory=list, max_length=32)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    is_deception: bool = False

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        ipaddress.ip_address(value.strip())
        return value.strip()

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("labels")
    @classmethod
    def _validate_labels(cls, labels: list[str]) -> list[str]:
        return [str(label).strip()[:64] for label in labels if str(label).strip()]


class CanonicalEvent(BaseModel):
    """Normalized OCSF-aligned security event persisted by SENTINEL-X."""

    model_config = ConfigDict(from_attributes=True)

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime
    source: str
    source_type: str

    ocsf_version: str = "1.3.0"
    ocsf_class_uid: int
    ocsf_category_uid: int
    ocsf_activity_id: int
    ocsf_severity_id: int

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None

    user: str | None = None
    host: str | None = None
    process_name: str | None = None
    domain: str | None = None
    file_hash: str | None = None
    asset_id: str | None = None

    action: str
    severity: int
    severity_label: str
    event_type: str
    raw_reference: str
    raw_hash: str
    dedup_key: str
    labels: list[str] = Field(default_factory=list)
    confidence: float
    is_deception: bool = False
    injection_suspected: bool = False
    untrusted_payload: dict[str, Any] = Field(default_factory=dict)
    ingested_at: datetime | None = None


class EventIngestItemResult(BaseModel):
    """Per-item ingestion status."""

    index: int
    status: str
    event_id: str | None = None
    quarantine_id: str | None = None
    dedup_key: str | None = None
    injection_suspected: bool = False
    error: str | None = None


class EventIngestResponse(BaseModel):
    """Summary returned by the event ingestion endpoint."""

    accepted: int
    deduplicated: int
    quarantined: int
    results: list[EventIngestItemResult]


class EventListResponse(BaseModel):
    """Paginated list of normalized canonical events."""

    total: int
    limit: int
    offset: int
    items: list[CanonicalEvent]


class QuarantinedEventOut(BaseModel):
    """Serialized quarantined event record."""

    model_config = ConfigDict(from_attributes=True)

    quarantine_id: str
    source: str
    reason: str
    error_details: str
    raw_payload: str
    raw_hash: str
    received_at: datetime
