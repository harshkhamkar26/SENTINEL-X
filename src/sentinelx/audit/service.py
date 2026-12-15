"""Append-only SHA-256 hash-chained audit trail and integrity verifier."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.db.models import AuditLogRecord

GENESIS_HASH = "0" * 64


class AuditChainVerificationResult(BaseModel):
    """Result of recomputing and verifying the audit hash chain."""

    valid: bool
    checked_records: int
    latest_hash: str
    broken_seq: int | None = None
    reason: str | None = None


def _normalize_timestamp(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    else:
        ts = ts.astimezone(UTC)
    return ts.isoformat(timespec="microseconds")


def compute_payload_hash(
    *,
    audit_id: str,
    timestamp: datetime,
    actor: str,
    actor_role: str,
    event_category: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    details: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest of audit event fields."""
    canonical = json.dumps(
        {
            "audit_id": audit_id,
            "timestamp": _normalize_timestamp(timestamp),
            "actor": actor,
            "actor_role": actor_role,
            "event_category": event_category,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_entry_hash(*, seq: int, prev_hash: str, payload_hash: str) -> str:
    """Chain sequence number, previous entry hash, and payload digest."""
    chain_input = f"{seq}|{prev_hash}|{payload_hash}"
    return hashlib.sha256(chain_input.encode("utf-8")).hexdigest()


class AuditService:
    """Service for recording and verifying tamper-evident audit records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def record(
        self,
        *,
        actor: str,
        actor_role: str,
        event_category: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        details: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
    ) -> AuditLogRecord:
        """Append a new hash-chained audit record inside the current transaction."""
        latest = self._session.execute(
            select(AuditLogRecord).order_by(AuditLogRecord.seq.desc()).limit(1)
        ).scalar_one_or_none()

        next_seq = 1 if latest is None else latest.seq + 1
        prev_hash = GENESIS_HASH if latest is None else latest.entry_hash
        audit_id = str(uuid4())
        ts = timestamp or datetime.now(UTC)
        clean_details = details or {}

        payload_hash = compute_payload_hash(
            audit_id=audit_id,
            timestamp=ts,
            actor=actor,
            actor_role=actor_role,
            event_category=event_category,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details=clean_details,
        )
        entry_hash = compute_entry_hash(
            seq=next_seq,
            prev_hash=prev_hash,
            payload_hash=payload_hash,
        )

        record = AuditLogRecord(
            seq=next_seq,
            audit_id=audit_id,
            timestamp=ts,
            actor=actor,
            actor_role=actor_role,
            event_category=event_category,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details=clean_details,
            prev_hash=prev_hash,
            payload_hash=payload_hash,
            entry_hash=entry_hash,
        )
        self._session.add(record)
        self._session.flush()
        return record

    def verify_chain(self) -> AuditChainVerificationResult:
        """Recompute and verify every link in the audit chain."""
        records = (
            self._session.execute(select(AuditLogRecord).order_by(AuditLogRecord.seq.asc()))
            .scalars()
            .all()
        )

        if not records:
            return AuditChainVerificationResult(
                valid=True,
                checked_records=0,
                latest_hash=GENESIS_HASH,
            )

        expected_prev_hash = GENESIS_HASH
        expected_seq = 1
        for record in records:
            if record.seq != expected_seq:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_records=expected_seq - 1,
                    latest_hash=expected_prev_hash,
                    broken_seq=record.seq,
                    reason=f"Sequence gap detected: expected {expected_seq}, found {record.seq}",
                )

            if record.prev_hash != expected_prev_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_records=expected_seq - 1,
                    latest_hash=expected_prev_hash,
                    broken_seq=record.seq,
                    reason="Previous hash mismatch",
                )

            expected_payload_hash = compute_payload_hash(
                audit_id=record.audit_id,
                timestamp=record.timestamp,
                actor=record.actor,
                actor_role=record.actor_role,
                event_category=record.event_category,
                action=record.action,
                resource_type=record.resource_type,
                resource_id=record.resource_id,
                outcome=record.outcome,
                details=record.details,
            )
            if record.payload_hash != expected_payload_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_records=expected_seq - 1,
                    latest_hash=expected_prev_hash,
                    broken_seq=record.seq,
                    reason="Payload hash mismatch",
                )

            expected_entry_hash = compute_entry_hash(
                seq=record.seq,
                prev_hash=record.prev_hash,
                payload_hash=expected_payload_hash,
            )
            if record.entry_hash != expected_entry_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_records=expected_seq - 1,
                    latest_hash=expected_prev_hash,
                    broken_seq=record.seq,
                    reason="Entry hash mismatch",
                )

            expected_prev_hash = record.entry_hash
            expected_seq += 1

        return AuditChainVerificationResult(
            valid=True,
            checked_records=len(records),
            latest_hash=expected_prev_hash,
        )
