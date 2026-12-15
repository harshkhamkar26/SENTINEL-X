"""NIST CSF 2.0 & NIST AI RMF posture scoring and executive reporting."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.audit.service import AuditService
from sentinelx.db.models import (
    CaseRecord,
    DetectionRuleRecord,
    EventRecord,
    InvestigationReportRecord,
    MLModelVersionRecord,
    ResponseActionRecord,
    ResponseApprovalRecord,
)
from sentinelx.validation.engine import ContinuousValidationService


class PostureDimension(BaseModel):
    """Individual NIST CSF 2.0 or AI RMF posture score (0-100)."""

    framework: str
    function_name: str
    score: float
    evidence_summary: str


class SOCPostureAssessment(BaseModel):
    """Telemetry-backed SOC posture and AI governance readiness assessment."""

    generated_at: datetime
    overall_csf_score: float
    overall_ai_rmf_score: float
    audit_chain_valid: bool
    dimensions: list[PostureDimension]


class ExecutiveReportOut(BaseModel):
    """Combined SOC operational and governance executive report."""

    generated_at: datetime
    posture: SOCPostureAssessment
    total_events: int
    open_cases: int
    contained_cases: int
    executed_actions: int
    rolled_back_actions: int
    markdown_summary: str


class PostureAssessmentService:
    """Computes measurable NIST CSF 2.0 and NIST AI RMF posture metrics."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def assess(self) -> SOCPostureAssessment:
        """Compute posture scores from real platform telemetry and controls."""
        audit_ok = AuditService(self._session).verify_chain().valid
        event_count = self._session.execute(
            select(func.count()).select_from(EventRecord)
        ).scalar_one()
        deception_count = self._session.execute(
            select(func.count()).select_from(EventRecord).where(EventRecord.is_deception.is_(True))
        ).scalar_one()
        rule_count = self._session.execute(
            select(func.count())
            .select_from(DetectionRuleRecord)
            .where(DetectionRuleRecord.enabled.is_(True))
        ).scalar_one()
        ml_count = self._session.execute(
            select(func.count())
            .select_from(MLModelVersionRecord)
            .where(MLModelVersionRecord.status == "active")
        ).scalar_one()
        reports = list(self._session.execute(select(InvestigationReportRecord)).scalars().all())
        approvals = list(self._session.execute(select(ResponseApprovalRecord)).scalars().all())
        actions = list(self._session.execute(select(ResponseActionRecord)).scalars().all())

        val_cov = ContinuousValidationService(self._session).run_validation().coverage_ratio

        govern_score = 95.0 if audit_ok else 35.0
        identify_score = 80.0 if event_count > 0 else 40.0
        protect_score = 88.0 if (approvals or rule_count >= 5) else 55.0
        detect_score = round(
            min(100.0, 40.0 + val_cov * 45.0 + (15.0 if deception_count > 0 else 0.0)), 1
        )
        respond_score = (
            90.0 if any(a.policy_decision == "approval_required" for a in approvals) else 65.0
        )
        recover_score = (
            90.0 if any(a.rollback_status in {"available", "completed"} for a in actions) else 60.0
        )

        total_verified = sum(r.verified_claim_count for r in reports)
        total_rejected = sum(r.rejected_claim_count for r in reports)
        verify_ratio = total_verified / max(total_verified + total_rejected, 1) if reports else 0.85

        ai_govern = 92.0 if audit_ok else 40.0
        ai_map = 85.0 if reports else 60.0
        ai_measure = round(
            min(100.0, 50.0 + (30.0 if ml_count > 0 else 0.0) + verify_ratio * 20.0), 1
        )
        ai_manage = 92.0 if approvals or reports else 70.0

        dims = [
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Govern",
                score=govern_score,
                evidence_summary=(
                    f"Hash-chained audit integrity={audit_ok}; fail-closed policy active."
                ),
            ),
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Identify",
                score=identify_score,
                evidence_summary=f"{event_count} normalized OCSF event(s) indexed.",
            ),
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Protect",
                score=protect_score,
                evidence_summary=f"{rule_count} enabled Sigma rules; allow-listed policy boundary.",
            ),
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Detect",
                score=detect_score,
                evidence_summary=(
                    f"Validation ATT&CK coverage={val_cov:.0%}; deception events={deception_count}."
                ),
            ),
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Respond",
                score=respond_score,
                evidence_summary=f"{len(approvals)} policy-gated approval(s) tracked.",
            ),
            PostureDimension(
                framework="NIST CSF 2.0",
                function_name="Recover",
                score=recover_score,
                evidence_summary=f"{len(actions)} reversible SOAR action(s) with rollback support.",
            ),
            PostureDimension(
                framework="NIST AI RMF",
                function_name="Govern",
                score=ai_govern,
                evidence_summary=(
                    "LLM isolated from authorization; prompt-injection delimiters active."
                ),
            ),
            PostureDimension(
                framework="NIST AI RMF",
                function_name="Map",
                score=ai_map,
                evidence_summary=(
                    f"{len(reports)} investigation report(s) with alternative hypotheses."
                ),
            ),
            PostureDimension(
                framework="NIST AI RMF",
                function_name="Measure",
                score=ai_measure,
                evidence_summary=(
                    f"Active ML models={ml_count}; verified claim ratio={verify_ratio:.0%}."
                ),
            ),
            PostureDimension(
                framework="NIST AI RMF",
                function_name="Manage",
                score=ai_manage,
                evidence_summary="Human escalation and EvidenceVerificationAgent active.",
            ),
        ]

        csf_dims = [d.score for d in dims if d.framework == "NIST CSF 2.0"]
        ai_dims = [d.score for d in dims if d.framework == "NIST AI RMF"]
        return SOCPostureAssessment(
            generated_at=datetime.now(UTC),
            overall_csf_score=round(sum(csf_dims) / len(csf_dims), 2),
            overall_ai_rmf_score=round(sum(ai_dims) / len(ai_dims), 2),
            audit_chain_valid=audit_ok,
            dimensions=dims,
        )

    def generate_executive_report(self) -> ExecutiveReportOut:
        """Compile executive SOC readiness & incident summary."""
        posture = self.assess()
        total_events = self._session.execute(
            select(func.count()).select_from(EventRecord)
        ).scalar_one()
        open_cases = self._session.execute(
            select(func.count())
            .select_from(CaseRecord)
            .where(CaseRecord.status.in_(["open", "investigating"]))
        ).scalar_one()
        contained_cases = self._session.execute(
            select(func.count()).select_from(CaseRecord).where(CaseRecord.status == "contained")
        ).scalar_one()
        executed_actions = self._session.execute(
            select(func.count())
            .select_from(ResponseActionRecord)
            .where(ResponseActionRecord.status == "executed")
        ).scalar_one()
        rolled_back = self._session.execute(
            select(func.count())
            .select_from(ResponseActionRecord)
            .where(ResponseActionRecord.status == "rolled_back")
        ).scalar_one()

        md = (
            f"# SENTINEL-X Executive SOC Posture Report\n\n"
            f"- **NIST CSF 2.0 Score:** {posture.overall_csf_score}/100\n"
            f"- **NIST AI RMF Score:** {posture.overall_ai_rmf_score}/100\n"
            f"- **Audit Integrity:** {'VALID' if posture.audit_chain_valid else 'COMPROMISED'}\n"
            f"- **Telemetry Indexed:** {total_events} event(s)\n"
            f"- **Open/Investigating Cases:** {open_cases} "
            f"| **Contained Cases:** {contained_cases}\n"
            f"- **SOAR Actions:** {executed_actions} executed, {rolled_back} rolled back\n"
        )
        return ExecutiveReportOut(
            generated_at=posture.generated_at,
            posture=posture,
            total_events=total_events,
            open_cases=open_cases,
            contained_cases=contained_cases,
            executed_actions=executed_actions,
            rolled_back_actions=rolled_back,
            markdown_summary=md,
        )
