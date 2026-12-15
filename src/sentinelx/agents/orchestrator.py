"""Deterministic multi-agent orchestrator with bounded retries, routing, and audit."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.agents.llm_provider import AgentReasoningProvider, DeterministicEvidenceProvider
from sentinelx.agents.schemas import (
    AgentExecutionState,
    AgentMessage,
    AgentStepOutput,
    InvestigationContext,
    InvestigationReportOut,
)
from sentinelx.agents.specialized import (
    BehaviourAnalysisAgent,
    DetectionImprovementAgent,
    EvidenceVerificationAgent,
    InvestigationAgent,
    ResponsePlanningAgent,
    RiskAssessmentAgent,
    ThreatIntelAgent,
    TriageAgent,
)
from sentinelx.audit.service import AuditService
from sentinelx.db.models import (
    AgentRunRecord,
    AlertDetectionLink,
    AlertRecord,
    CaseRecord,
    DetectionRecord,
    EventRecord,
    EvidenceRecord,
    InvestigationReportRecord,
)


class AgentOrchestrator:
    """Coordinates specialized SOC agents with deterministic routing and evidence verification."""

    def __init__(
        self,
        session: Session,
        *,
        provider: AgentReasoningProvider | None = None,
        audit_service: AuditService | None = None,
        max_retries: int = 1,
        agent_timeout_seconds: float = 10.0,
    ) -> None:
        self._session = session
        self._provider = provider or DeterministicEvidenceProvider()
        self._audit = audit_service or AuditService(session)
        self._max_retries = max_retries
        self._timeout = agent_timeout_seconds

        self._triage = TriageAgent()
        self._ti = ThreatIntelAgent()
        self._behaviour = BehaviourAnalysisAgent()
        self._investigation = InvestigationAgent()
        self._risk = RiskAssessmentAgent()
        self._verifier = EvidenceVerificationAgent()
        self._response = ResponsePlanningAgent()
        self._improvement = DetectionImprovementAgent()

    def build_context(self, case_id: str) -> InvestigationContext:
        """Load verified case, alerts, detections, and events into InvestigationContext."""
        case = self._session.get(CaseRecord, case_id)
        if case is None:
            raise ValueError(f"Case '{case_id}' not found.")

        alerts = list(
            self._session.execute(select(AlertRecord).where(AlertRecord.case_id == case_id))
            .scalars()
            .all()
        )
        alert_ids = [a.alert_id for a in alerts]

        det_ids: set[str] = set()
        if alert_ids:
            det_ids.update(
                self._session.execute(
                    select(AlertDetectionLink.detection_id).where(
                        AlertDetectionLink.alert_id.in_(alert_ids)
                    )
                )
                .scalars()
                .all()
            )
        ev_rows = list(
            self._session.execute(select(EvidenceRecord).where(EvidenceRecord.case_id == case_id))
            .scalars()
            .all()
        )
        for ev_rec in ev_rows:
            if ev_rec.detection_id:
                det_ids.add(ev_rec.detection_id)

        detections = (
            list(
                self._session.execute(
                    select(DetectionRecord).where(DetectionRecord.detection_id.in_(det_ids))
                )
                .scalars()
                .all()
            )
            if det_ids
            else []
        )
        event_ids = {d.event_id for d in detections} | {
            ev_rec.event_id for ev_rec in ev_rows if ev_rec.event_id
        }
        events = (
            list(
                self._session.execute(
                    select(EventRecord)
                    .where(EventRecord.event_id.in_(event_ids))
                    .order_by(EventRecord.timestamp.asc())
                )
                .scalars()
                .all()
            )
            if event_ids
            else []
        )

        return InvestigationContext(
            case_id=case.case_id,
            case_title=case.title,
            case_severity=case.severity_label,
            events=[
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat(),
                    "source": e.source,
                    "source_type": e.source_type,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "dst_port": e.dst_port,
                    "user": e.user,
                    "host": e.host,
                    "process_name": e.process_name,
                    "domain": e.domain,
                    "file_hash": e.file_hash,
                    "asset_id": e.asset_id,
                    "action": e.action,
                    "event_type": e.event_type,
                    "severity_label": e.severity_label,
                    "is_deception": e.is_deception,
                    "injection_suspected": e.injection_suspected,
                }
                for e in events
            ],
            detections=[
                {
                    "detection_id": d.detection_id,
                    "event_id": d.event_id,
                    "rule_id": d.rule_id,
                    "rule_title": d.rule_title,
                    "detector_type": d.detector_type,
                    "score": d.score,
                    "confidence": d.confidence,
                    "severity_label": d.severity_label,
                    "mitre_techniques": d.mitre_techniques,
                }
                for d in detections
            ],
            alerts=[
                {
                    "alert_id": a.alert_id,
                    "title": a.title,
                    "severity_label": a.severity_label,
                    "confidence": a.confidence,
                    "mitre_techniques": a.mitre_techniques,
                }
                for a in alerts
            ],
            valid_event_ids={e.event_id for e in events},
            valid_detection_ids={d.detection_id for d in detections},
            event_timestamps={e.event_id: e.timestamp.isoformat() for e in events},
        )

    def _execute_agent(
        self,
        agent: Any,
        ctx: InvestigationContext,
    ) -> AgentRunRecord:
        last_error: str | None = None
        output: AgentStepOutput | None = None
        attempt = 0
        t0 = time.perf_counter()

        for attempt_num in range(1, self._max_retries + 2):
            attempt = attempt_num
            try:
                output = agent.run(ctx, self._session, self._provider)
                if (time.perf_counter() - t0) > self._timeout:
                    raise TimeoutError(f"Agent '{agent.name}' exceeded timeout of {self._timeout}s")
                break
            except Exception as exc:
                last_error = str(exc)
                output = None

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if output is None:
            ctx.escalated_to_human = True
            ctx.escalation_reasons.append(f"Agent '{agent.name}' failed: {last_error}")
            run_rec = AgentRunRecord(
                case_id=ctx.case_id,
                agent_name=agent.name,
                execution_state=AgentExecutionState.FAILED.value,
                attempt=attempt,
                duration_ms=duration_ms,
                confidence=0.0,
                uncertainty=1.0,
                input_summary={"event_count": len(ctx.events)},
                output_payload={},
                error_message=last_error,
            )
        else:
            ctx.communication_log.append(
                AgentMessage(
                    timestamp=datetime.now(UTC),
                    sender=agent.name,
                    recipient="orchestrator",
                    message_type="agent_result",
                    payload_summary=output.summary,
                )
            )
            run_rec = AgentRunRecord(
                case_id=ctx.case_id,
                agent_name=agent.name,
                execution_state=output.execution_state.value,
                attempt=attempt,
                duration_ms=duration_ms,
                confidence=output.confidence,
                uncertainty=output.uncertainty,
                input_summary={
                    "event_count": len(ctx.events),
                    "detection_count": len(ctx.detections),
                },
                output_payload=output.data,
                error_message=output.error,
            )

        self._session.add(run_rec)
        self._session.flush()
        return run_rec

    def investigate_case(
        self,
        case_id: str,
        *,
        actor: str = "system",
        actor_role: str = "system",
        force_full: bool = False,
    ) -> InvestigationReportOut:
        """Run deterministic multi-agent investigation and persist verified report."""
        ctx = self.build_context(case_id)
        runs: list[AgentRunRecord] = []

        # 1. Always run Triage first
        runs.append(self._execute_agent(self._triage, ctx))
        if force_full:
            ctx.routing_tier = "full_investigation"

        # 2. Deterministic routing: only invoke full pipeline when justified
        if ctx.routing_tier == "full_investigation":
            for agent in (
                self._ti,
                self._behaviour,
                self._investigation,
                self._risk,
                self._verifier,
                self._response,
                self._improvement,
            ):
                runs.append(self._execute_agent(agent, ctx))
        else:
            # Verify triage conclusion even in triage_only mode
            runs.append(self._execute_agent(self._verifier, ctx))

        risk_score = ctx.risk_breakdown.total_risk_score if ctx.risk_breakdown else 30.0
        if risk_score >= 80.0:
            ctx.escalated_to_human = True
            ctx.escalation_reasons.append(
                f"High risk score ({risk_score}/100) requires analyst review."
            )

        missing = sorted({m for c in ctx.verified_conclusions for m in c.missing_evidence})
        exec_summary = (
            f"Case '{ctx.case_title}' routed via {ctx.routing_tier}. "
            f"Verified {len(ctx.verified_conclusions)} conclusion(s), "
            f"rejected {len(ctx.rejected_conclusions)} unsupported claim(s). "
            f"Risk score: {risk_score}/100."
        )

        report = InvestigationReportRecord(
            case_id=ctx.case_id,
            routing_tier=ctx.routing_tier,
            executive_summary=exec_summary,
            timeline=[t.model_dump() for t in ctx.timeline],
            hypotheses=[h.model_dump() for h in ctx.hypotheses],
            conclusions=[
                c.model_dump() for c in ctx.verified_conclusions + ctx.rejected_conclusions
            ],
            verified_claim_count=len(ctx.verified_conclusions),
            rejected_claim_count=len(ctx.rejected_conclusions),
            missing_evidence=missing,
            recommended_actions=[a.model_dump() for a in ctx.proposed_actions],
            risk_score=risk_score,
            risk_breakdown=ctx.risk_breakdown.model_dump() if ctx.risk_breakdown else {},
            escalated_to_human=ctx.escalated_to_human,
        )
        self._session.add(report)

        case_rec = self._session.get(CaseRecord, ctx.case_id)
        if case_rec is not None:
            case_rec.risk_score = risk_score
            case_rec.status = "investigating"
            if ctx.risk_breakdown:
                case_rec.severity_label = ctx.risk_breakdown.severity_tier
                case_rec.priority = ctx.risk_breakdown.severity_tier

        self._session.flush()
        self._audit.record(
            actor=actor,
            actor_role=actor_role,
            event_category="investigation",
            action="case_investigated",
            resource_type="case",
            resource_id=ctx.case_id,
            outcome="escalated" if ctx.escalated_to_human else "completed",
            details={
                "report_id": report.report_id,
                "routing_tier": ctx.routing_tier,
                "verified_claims": report.verified_claim_count,
                "rejected_claims": report.rejected_claim_count,
                "risk_score": risk_score,
            },
        )
        self._session.commit()

        return InvestigationReportOut(
            report_id=report.report_id,
            case_id=report.case_id,
            routing_tier=report.routing_tier,
            executive_summary=report.executive_summary,
            timeline=report.timeline,
            hypotheses=report.hypotheses,
            conclusions=report.conclusions,
            verified_claim_count=report.verified_claim_count,
            rejected_claim_count=report.rejected_claim_count,
            missing_evidence=report.missing_evidence,
            recommended_actions=report.recommended_actions,
            risk_score=report.risk_score,
            risk_breakdown=report.risk_breakdown,
            escalated_to_human=report.escalated_to_human,
            agent_runs=[
                {
                    "run_id": r.run_id,
                    "agent_name": r.agent_name,
                    "execution_state": r.execution_state,
                    "duration_ms": r.duration_ms,
                    "confidence": r.confidence,
                    "uncertainty": r.uncertainty,
                }
                for r in runs
            ],
        )
