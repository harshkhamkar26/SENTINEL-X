"""Deterministic fail-closed policy evaluation and approval state machine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.db.models import CaseRecord, ResponseApprovalRecord
from sentinelx.twin.simulator import DigitalTwinSimulator

ALLOWLISTED_ACTIONS: dict[str, dict[str, Any]] = {
    "create_ticket": {
        "impact_level": "low",
        "auto_execute_allowed": True,
        "default_rollback": "Close SOC incident ticket",
    },
    "block_ip": {
        "impact_level": "medium",
        "auto_execute_allowed": False,
        "default_rollback": "Remove perimeter firewall block rule",
    },
    "disable_user": {
        "impact_level": "high",
        "auto_execute_allowed": False,
        "default_rollback": "Re-enable account after credential reset",
    },
    "isolate_host": {
        "impact_level": "high",
        "auto_execute_allowed": False,
        "default_rollback": "Restore host network ACL",
    },
}


class PolicyEvaluationOut(BaseModel):
    """Result of evaluating a proposed response action against deterministic policy."""

    approval_id: str
    case_id: str
    action_type: str
    target: str
    impact_level: str
    operational_impact_score: float
    policy_decision: str
    approval_status: str
    rollback_plan: str
    twin_simulation: dict[str, Any]
    expires_at: datetime


class PolicyEngineService:
    """Fail-closed deterministic policy gate governing SOAR action authorization."""

    def __init__(
        self,
        session: Session,
        *,
        twin: DigitalTwinSimulator | None = None,
        audit_service: AuditService | None = None,
        approval_ttl_minutes: int = 60,
    ) -> None:
        self._session = session
        self._twin = twin or DigitalTwinSimulator()
        self._audit = audit_service or AuditService(session)
        self._ttl = timedelta(minutes=approval_ttl_minutes)

    def evaluate_action(
        self,
        *,
        case_id: str,
        action_type: str,
        target: str,
        rollback_plan: str | None = None,
        requested_by: str = "analyst",
        actor_role: str = "analyst",
    ) -> PolicyEvaluationOut:
        """Evaluate allow-list, Digital Twin impact, and human approval requirements."""
        if self._session.get(CaseRecord, case_id) is None:
            raise ValueError(f"Case '{case_id}' not found.")

        spec = ALLOWLISTED_ACTIONS.get(action_type)
        twin_res = self._twin.simulate_response(action_type=action_type, target=target)
        now = datetime.now(UTC)

        if spec is None:
            # Fail closed on any action not explicitly in the allow-list
            rec = ResponseApprovalRecord(
                case_id=case_id,
                action_type=action_type,
                target=target,
                impact_level="critical",
                operational_impact_score=100.0,
                policy_decision="denied",
                approval_status="rejected",
                rollback_plan="N/A (action denied)",
                twin_simulation=twin_res.model_dump(),
                requested_by=requested_by,
                decided_by="policy_engine",
                expires_at=now,
                decided_at=now,
            )
            self._session.add(rec)
            self._session.flush()
            self._audit.record(
                actor=requested_by,
                actor_role=actor_role,
                event_category="policy",
                action="response_action_denied",
                resource_type="response_approval",
                resource_id=rec.approval_id,
                outcome="denied",
                details={"action_type": action_type, "reason": "not_in_allowlist"},
            )
            self._session.commit()
            return self._to_out(rec)

        impact_level = spec["impact_level"]
        if twin_res.operational_impact_score >= 60.0:
            impact_level = "high"

        auto_allowed = (
            bool(spec["auto_execute_allowed"]) and twin_res.operational_impact_score < 20.0
        )
        policy_decision = "auto_permitted" if auto_allowed else "approval_required"
        approval_status = "approved" if auto_allowed else "pending"

        rec = ResponseApprovalRecord(
            case_id=case_id,
            action_type=action_type,
            target=target,
            impact_level=impact_level,
            operational_impact_score=twin_res.operational_impact_score,
            policy_decision=policy_decision,
            approval_status=approval_status,
            rollback_plan=rollback_plan or spec["default_rollback"],
            twin_simulation=twin_res.model_dump(),
            requested_by=requested_by,
            decided_by="policy_engine" if auto_allowed else None,
            expires_at=now + self._ttl,
            decided_at=now if auto_allowed else None,
        )
        self._session.add(rec)
        self._session.flush()
        self._audit.record(
            actor=requested_by,
            actor_role=actor_role,
            event_category="policy",
            action="response_policy_evaluated",
            resource_type="response_approval",
            resource_id=rec.approval_id,
            outcome=policy_decision,
            details={
                "action_type": action_type,
                "target": target,
                "operational_impact": twin_res.operational_impact_score,
            },
        )
        self._session.commit()
        return self._to_out(rec)

    def decide_approval(
        self,
        *,
        approval_id: str,
        approved: bool,
        decided_by: str,
        actor_role: str,
    ) -> PolicyEvaluationOut:
        """Approve or reject a pending high/medium-impact action."""
        rec = self._session.get(ResponseApprovalRecord, approval_id)
        if rec is None:
            raise ValueError(f"Approval '{approval_id}' not found.")
        if rec.policy_decision == "denied":
            raise ValueError("Policy-denied actions cannot be overridden via approval.")
        if rec.approval_status != "pending":
            raise ValueError(f"Approval is already in state '{rec.approval_status}'.")

        now = datetime.now(UTC)
        expires = (
            rec.expires_at.replace(tzinfo=UTC) if rec.expires_at.tzinfo is None else rec.expires_at
        )
        if now > expires:
            rec.approval_status = "expired"
            rec.decided_by = decided_by
            rec.decided_at = now
            self._session.commit()
            raise ValueError("Approval request has expired.")

        rec.approval_status = "approved" if approved else "rejected"
        rec.decided_by = decided_by
        rec.decided_at = now
        self._session.flush()
        self._audit.record(
            actor=decided_by,
            actor_role=actor_role,
            event_category="policy",
            action="response_approval_decided",
            resource_type="response_approval",
            resource_id=approval_id,
            outcome=rec.approval_status,
            details={"action_type": rec.action_type, "target": rec.target},
        )
        self._session.commit()
        return self._to_out(rec)

    @staticmethod
    def _to_out(rec: ResponseApprovalRecord) -> PolicyEvaluationOut:
        return PolicyEvaluationOut(
            approval_id=rec.approval_id,
            case_id=rec.case_id,
            action_type=rec.action_type,
            target=rec.target,
            impact_level=rec.impact_level,
            operational_impact_score=rec.operational_impact_score,
            policy_decision=rec.policy_decision,
            approval_status=rec.approval_status,
            rollback_plan=rec.rollback_plan,
            twin_simulation=rec.twin_simulation,
            expires_at=rec.expires_at,
        )
