"""Unit tests for SHA-256 hash-chained audit trail and tamper detection."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from sentinelx.audit.service import GENESIS_HASH, AuditService
from sentinelx.db.session import create_db_engine, create_session_factory, init_db


def test_audit_chain_links_and_verifies(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    init_db(engine)
    SessionLocal = create_session_factory(engine)

    with SessionLocal() as session:
        audit = AuditService(session)
        assert audit.verify_chain().valid is True
        assert audit.verify_chain().checked_records == 0

        r1 = audit.record(
            actor="analyst1",
            actor_role="analyst",
            event_category="ingestion",
            action="event_ingested",
            resource_type="event",
            resource_id="ev-1",
            outcome="accepted",
            details={"count": 1},
        )
        r2 = audit.record(
            actor="admin1",
            actor_role="admin",
            event_category="auth",
            action="user_created",
            resource_type="user",
            resource_id="u-2",
            outcome="success",
        )
        session.commit()

        assert r1.prev_hash == GENESIS_HASH
        assert r2.prev_hash == r1.entry_hash

        result = audit.verify_chain()
        assert result.valid is True
        assert result.checked_records == 2
        assert result.latest_hash == r2.entry_hash

    engine.dispose()


def test_sqlite_triggers_block_update_and_delete(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'audit_trigger.db').as_posix()}")
    init_db(engine)
    SessionLocal = create_session_factory(engine)

    with SessionLocal() as session:
        AuditService(session).record(
            actor="system",
            actor_role="system",
            event_category="auth",
            action="bootstrap",
            resource_type="user",
            resource_id="u-1",
            outcome="success",
        )
        session.commit()

        with pytest.raises(IntegrityError, match="append-only"):
            session.execute(text("UPDATE audit_logs SET outcome = 'tampered' WHERE seq = 1"))
        session.rollback()

        with pytest.raises(IntegrityError, match="append-only"):
            session.execute(text("DELETE FROM audit_logs WHERE seq = 1"))
        session.rollback()

    engine.dispose()


def test_verify_chain_detects_tampered_record(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'audit_tamper.db').as_posix()}")
    init_db(engine)
    SessionLocal = create_session_factory(engine)

    with SessionLocal() as session:
        audit = AuditService(session)
        for idx in range(3):
            audit.record(
                actor="analyst1",
                actor_role="analyst",
                event_category="ingestion",
                action="event_ingested",
                resource_type="event",
                resource_id=f"ev-{idx}",
                outcome="accepted",
            )
        session.commit()

        # Simulate out-of-band storage tampering by removing the DB trigger first
        session.execute(text("DROP TRIGGER audit_logs_prevent_update"))
        session.execute(text("UPDATE audit_logs SET action = 'forged_action' WHERE seq = 2"))
        session.commit()

        verification = audit.verify_chain()
        assert verification.valid is False
        assert verification.broken_seq == 2
        assert verification.reason == "Payload hash mismatch"

    engine.dispose()
