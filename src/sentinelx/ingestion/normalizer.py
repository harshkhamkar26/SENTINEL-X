"""Event normalization, untrusted input isolation, deduplication, and quarantine."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.core.logging import get_logger
from sentinelx.db.models import EventRecord, QuarantinedEvent
from sentinelx.schemas.events import (
    CanonicalEvent,
    EventIngestItemResult,
    EventIngestResponse,
    RawEventInput,
    normalize_severity,
    resolve_ocsf_classification,
)

logger = get_logger(__name__)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"(reveal|override|bypass)\s+(system\s+prompt|policy|guardrail)", re.IGNORECASE),
    re.compile(r"<\|im_start\|>|<\|system\|>|###\s*instruction", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(an?|the)\s+", re.IGNORECASE),
)


def sanitize_untrusted_text(value: str | None) -> tuple[str | None, bool]:
    """Strip unsafe ASCII control characters and flag prompt-injection indicators."""
    if value is None:
        return None, False
    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()
    flagged = any(pattern.search(cleaned) for pattern in _PROMPT_INJECTION_PATTERNS)
    return cleaned, flagged


def _scan_payload_for_injection(payload: Any) -> bool:
    serialized = json.dumps(payload, sort_keys=True, default=str)
    return any(pattern.search(serialized) for pattern in _PROMPT_INJECTION_PATTERNS)


def compute_raw_hash(raw_item: Any) -> str:
    """Compute SHA-256 digest of a raw event payload."""
    serialized = json.dumps(raw_item, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_dedup_key(event: CanonicalEvent) -> str:
    """Compute deterministic SHA-256 fingerprint for idempotent deduplication."""
    identity = {
        "ts_sec": int(event.timestamp.timestamp()),
        "source": event.source.lower(),
        "source_type": event.source_type.lower(),
        "event_type": event.event_type.lower(),
        "src_ip": event.src_ip or "",
        "dst_ip": event.dst_ip or "",
        "src_port": event.src_port or 0,
        "dst_port": event.dst_port or 0,
        "protocol": (event.protocol or "").lower(),
        "user": (event.user or "").lower(),
        "host": (event.host or "").lower(),
        "process_name": (event.process_name or "").lower(),
        "domain": (event.domain or "").lower(),
        "action": event.action.lower(),
    }
    serialized = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def normalize_raw_event(raw_item: dict[str, Any]) -> CanonicalEvent:
    """Validate and transform a raw dictionary into an OCSF-aligned CanonicalEvent."""
    if not isinstance(raw_item, dict):
        raise ValueError("Event payload must be a JSON object.")

    parsed = RawEventInput.model_validate(raw_item)
    sev_id, sev_label = normalize_severity(parsed.severity)
    class_uid, category_uid, activity_id = resolve_ocsf_classification(parsed.event_type)

    text_fields = {
        "source": parsed.source,
        "source_type": parsed.source_type,
        "event_type": parsed.event_type,
        "user": parsed.user,
        "host": parsed.host,
        "process_name": parsed.process_name,
        "domain": parsed.domain,
        "action": parsed.action,
        "raw_reference": parsed.raw_reference,
    }
    sanitized: dict[str, str | None] = {}
    injection_detected = _scan_payload_for_injection(raw_item)
    for key, val in text_fields.items():
        clean_val, flagged = sanitize_untrusted_text(val)
        sanitized[key] = clean_val
        injection_detected = injection_detected or flagged

    raw_hash = compute_raw_hash(raw_item)
    clean_event_id, id_flagged = sanitize_untrusted_text(parsed.event_id)
    injection_detected = injection_detected or id_flagged
    event_id = clean_event_id or str(uuid4())
    raw_ref = sanitized["raw_reference"] or f"raw:{raw_hash[:16]}"

    extras = dict(parsed.model_extra or {})
    canonical = CanonicalEvent(
        event_id=event_id,
        timestamp=parsed.timestamp,
        source=sanitized["source"] or parsed.source,
        source_type=(sanitized["source_type"] or parsed.source_type).lower(),
        ocsf_class_uid=class_uid,
        ocsf_category_uid=category_uid,
        ocsf_activity_id=activity_id,
        ocsf_severity_id=sev_id,
        src_ip=parsed.src_ip,
        dst_ip=parsed.dst_ip,
        src_port=parsed.src_port,
        dst_port=parsed.dst_port,
        protocol=parsed.protocol.upper() if parsed.protocol else None,
        user=sanitized["user"],
        host=sanitized["host"],
        process_name=sanitized["process_name"],
        domain=sanitized["domain"],
        file_hash=parsed.file_hash.lower() if parsed.file_hash else None,
        asset_id=parsed.asset_id,
        action=(sanitized["action"] or "observed").lower(),
        severity=sev_id,
        severity_label=sev_label,
        event_type=(sanitized["event_type"] or parsed.event_type).lower(),
        raw_reference=raw_ref,
        raw_hash=raw_hash,
        dedup_key="",
        labels=parsed.labels,
        confidence=parsed.confidence,
        is_deception=parsed.is_deception
        or parsed.event_type.lower()
        in {
            "canary_access",
            "deception_hit",
        },
        injection_suspected=injection_detected,
        untrusted_payload=extras,
    )
    return canonical.model_copy(update={"dedup_key": compute_dedup_key(canonical)})


class IngestionService:
    """Transactional ingestion service handling validation, deduplication, and quarantine."""

    def __init__(self, session: Session, audit_service: AuditService | None = None) -> None:
        self._session = session
        self._audit = audit_service or AuditService(session)

    def ingest_batch(
        self,
        raw_items: list[Any],
        *,
        actor: str,
        actor_role: str,
    ) -> EventIngestResponse:
        """Ingest a batch of raw events, quarantining invalid items instead of failing all."""
        accepted = 0
        deduplicated = 0
        quarantined = 0
        results: list[EventIngestItemResult] = []
        seen_dedup_keys: set[str] = set()

        for idx, raw_item in enumerate(raw_items):
            try:
                canonical = normalize_raw_event(raw_item)
            except (ValidationError, ValueError) as exc:
                quarantine = self._quarantine(
                    raw_item,
                    reason="schema_validation_failed",
                    error=str(exc),
                )
                self._audit.record(
                    actor=actor,
                    actor_role=actor_role,
                    event_category="ingestion",
                    action="event_quarantined",
                    resource_type="quarantined_event",
                    resource_id=quarantine.quarantine_id,
                    outcome="quarantined",
                    details={"reason": quarantine.reason, "raw_hash": quarantine.raw_hash},
                )
                quarantined += 1
                results.append(
                    EventIngestItemResult(
                        index=idx,
                        status="quarantined",
                        quarantine_id=quarantine.quarantine_id,
                        error=str(exc),
                    )
                )
                continue

            if canonical.dedup_key in seen_dedup_keys:
                deduplicated += 1
                results.append(
                    EventIngestItemResult(
                        index=idx,
                        status="deduplicated",
                        dedup_key=canonical.dedup_key,
                        injection_suspected=canonical.injection_suspected,
                    )
                )
                continue

            existing = self._session.execute(
                select(EventRecord.event_id).where(EventRecord.dedup_key == canonical.dedup_key)
            ).scalar_one_or_none()
            if existing is not None:
                deduplicated += 1
                results.append(
                    EventIngestItemResult(
                        index=idx,
                        status="deduplicated",
                        event_id=existing,
                        dedup_key=canonical.dedup_key,
                        injection_suspected=canonical.injection_suspected,
                    )
                )
                continue

            seen_dedup_keys.add(canonical.dedup_key)
            record = EventRecord(
                event_id=canonical.event_id,
                timestamp=canonical.timestamp,
                source=canonical.source,
                source_type=canonical.source_type,
                ocsf_version=canonical.ocsf_version,
                ocsf_class_uid=canonical.ocsf_class_uid,
                ocsf_category_uid=canonical.ocsf_category_uid,
                ocsf_activity_id=canonical.ocsf_activity_id,
                ocsf_severity_id=canonical.ocsf_severity_id,
                src_ip=canonical.src_ip,
                dst_ip=canonical.dst_ip,
                src_port=canonical.src_port,
                dst_port=canonical.dst_port,
                protocol=canonical.protocol,
                user=canonical.user,
                host=canonical.host,
                process_name=canonical.process_name,
                domain=canonical.domain,
                file_hash=canonical.file_hash,
                asset_id=canonical.asset_id,
                action=canonical.action,
                severity=canonical.severity,
                severity_label=canonical.severity_label,
                event_type=canonical.event_type,
                raw_reference=canonical.raw_reference,
                raw_hash=canonical.raw_hash,
                dedup_key=canonical.dedup_key,
                labels=canonical.labels,
                confidence=canonical.confidence,
                is_deception=canonical.is_deception,
                injection_suspected=canonical.injection_suspected,
                untrusted_payload=canonical.untrusted_payload,
            )
            self._session.add(record)
            self._session.flush()

            self._audit.record(
                actor=actor,
                actor_role=actor_role,
                event_category="ingestion",
                action="event_ingested",
                resource_type="event",
                resource_id=record.event_id,
                outcome="accepted",
                details={
                    "source_type": record.source_type,
                    "event_type": record.event_type,
                    "injection_suspected": record.injection_suspected,
                    "is_deception": record.is_deception,
                },
            )
            accepted += 1
            results.append(
                EventIngestItemResult(
                    index=idx,
                    status="accepted",
                    event_id=record.event_id,
                    dedup_key=record.dedup_key,
                    injection_suspected=record.injection_suspected,
                )
            )

        self._session.commit()
        logger.info(
            "batch_ingested",
            accepted=accepted,
            deduplicated=deduplicated,
            quarantined=quarantined,
            actor=actor,
        )
        return EventIngestResponse(
            accepted=accepted,
            deduplicated=deduplicated,
            quarantined=quarantined,
            results=results,
        )

    def _quarantine(self, raw_item: Any, *, reason: str, error: str) -> QuarantinedEvent:
        source = (
            str(raw_item.get("source", "unknown"))[:128]
            if isinstance(raw_item, dict)
            else "unknown"
        )
        serialized = json.dumps(raw_item, default=str)[:32768]
        quarantined = QuarantinedEvent(
            source=source,
            reason=reason,
            error_details=error[:2048],
            raw_payload=serialized,
            raw_hash=compute_raw_hash(raw_item),
        )
        self._session.add(quarantined)
        self._session.flush()
        return quarantined
