"""Safe allow-listed, dry-run/lab-only SOAR response adapters with rollback."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.db.models import CaseRecord, ResponseActionRecord, ResponseApprovalRecord
from sentinelx.policy.engine import ALLOWLISTED_ACTIONS


class SOARExecutionOut(BaseModel):
    """Result of executing or rolling back an approved SOAR response action."""

    action_id: str
    approval_id: str
    case_id: str
    adapter_name: str
    action_type: str
    target: str
    dry_run: bool
    status: str
    rollback_status: str
    result_payload: dict[str, Any]
    executed_at: datetime
    rolled_back_at: datetime | None = None


class SOARExecutorService:
    """Executes policy-approved, allow-listed containment actions in safe lab mode."""

    _ADAPTER_MAP: dict[str, str] = {
        "create_ticket": "lab_ticketing_adapter",
        "block_ip": "lab_firewall_adapter",
        "disable_user": "lab_iam_adapter",
        "isolate_host": "lab_edr_isolation_adapter",
    }

    def __init__(self, session: Session, audit_service: AuditService | None = None) -> None:
        self._session = session
        self._audit = audit_service or AuditService(session)

    def execute_approved(
        self,
        *,
        approval_id: str,
        executor: str,
        actor_role: str,
        dry_run: bool = True,
    ) -> SOARExecutionOut:
        """Execute an approved response action idempotently and record audit trail."""
        approval = self._session.get(ResponseApprovalRecord, approval_id)
        if approval is None:
            raise ValueError(f"Approval '{approval_id}' not found.")
        if approval.action_type not in ALLOWLISTED_ACTIONS or approval.policy_decision == "denied":
            raise PermissionError("Action is not permitted by deterministic policy.")
        if approval.approval_status == "executed":
            existing = self._session.execute(
                select(ResponseActionRecord).where(ResponseActionRecord.approval_id == approval_id)
            ).scalar_one_or_none()
            if existing is not None:
                return self._to_out(existing)
        if approval.approval_status != "approved":
            raise PermissionError(
                f"Cannot execute action: approval status is '{approval.approval_status}'."
            )

        now = datetime.now(UTC)
        expires = (
            approval.expires_at.replace(tzinfo=UTC)
            if approval.expires_at.tzinfo is None
            else approval.expires_at
        )
        if now > expires:
            approval.approval_status = "expired"
            self._session.commit()
            raise PermissionError("Cannot execute action: approval has expired.")

        adapter_name = self._ADAPTER_MAP[approval.action_type]
        result_payload = {
            "mode": "lab_dry_run" if dry_run else "lab_simulated_apply",
            "action": approval.action_type,
            "target": approval.target,
            "reversible": True,
            "rollback_plan": approval.rollback_plan,
        }

        action_rec = ResponseActionRecord(
            approval_id=approval.approval_id,
            case_id=approval.case_id,
            adapter_name=adapter_name,
            action_type=approval.action_type,
            target=approval.target,
            dry_run=dry_run,
            status="executed",
            result_payload=result_payload,
            rollback_status="available",
        )
        approval.approval_status = "executed"
        case_rec = self._session.get(CaseRecord, approval.case_id)
        if case_rec is not None and approval.action_type in {
            "block_ip",
            "disable_user",
            "isolate_host",
        }:
            case_rec.status = "contained"

        self._session.add(action_rec)
        self._session.flush()
        self._audit.record(
            actor=executor,
            actor_role=actor_role,
            event_category="soar",
            action="soar_action_executed",
            resource_type="response_action",
            resource_id=action_rec.action_id,
            outcome="success",
            details={
                "approval_id": approval_id,
                "adapter": adapter_name,
                "action_type": approval.action_type,
                "target": approval.target,
                "dry_run": dry_run,
            },
        )
        self._session.commit()
        return self._to_out(action_rec)

    def rollback_action(
        self,
        *,
        action_id: str,
        actor: str,
        actor_role: str,
    ) -> SOARExecutionOut:
        """Reverse a previously executed containment action and record audit trail."""
        action_rec = self._session.get(ResponseActionRecord, action_id)
        if action_rec is None:
            raise ValueError(f"Response action '{action_id}' not found.")
        if action_rec.status == "rolled_back":
            return self._to_out(action_rec)

        now = datetime.now(UTC)
        action_rec.status = "rolled_back"
        action_rec.rollback_status = "completed"
        action_rec.rolled_back_at = now

        approval = self._session.get(ResponseApprovalRecord, action_rec.approval_id)
        if approval is not None:
            approval.approval_status = "rolled_back"

        self._session.flush()
        self._audit.record(
            actor=actor,
            actor_role=actor_role,
            event_category="soar",
            action="soar_action_rolled_back",
            resource_type="response_action",
            resource_id=action_rec.action_id,
            outcome="success",
            details={"action_type": action_rec.action_type, "target": action_rec.target},
        )
        self._session.commit()
        return self._to_out(action_rec)

    @staticmethod
    def _to_out(rec: ResponseActionRecord) -> SOARExecutionOut:
        return SOARExecutionOut(
            action_id=rec.action_id,
            approval_id=rec.approval_id,
            case_id=rec.case_id,
            adapter_name=rec.adapter_name,
            action_type=rec.action_type,
            target=rec.target,
            dry_run=rec.dry_run,
            status=rec.status,
            rollback_status=rec.rollback_status,
            result_payload=rec.result_payload,
            executed_at=rec.executed_at,
            rolled_back_at=rec.rolled_back_at,
        )
