"""Eight specialized cybersecurity investigation agents + evidence verification gate."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.agents.llm_provider import AgentReasoningProvider
from sentinelx.agents.schemas import (
    AgentExecutionState,
    AgentStepOutput,
    Hypothesis,
    InvestigationContext,
    ProposedResponseOption,
    RiskBreakdown,
    StructuredConclusion,
    TimelineEntry,
)
from sentinelx.db.models import AnalystFeedbackRecord, EventRecord
from sentinelx.graph.service import KnowledgeGraphService
from sentinelx.intel.service import ThreatIntelService

_SEVERITY_SCORE_MAP: dict[str, float] = {
    "informational": 15.0,
    "low": 30.0,
    "medium": 55.0,
    "high": 80.0,
    "critical": 95.0,
    "fatal": 100.0,
}


class TriageAgent:
    """Evaluates alert severity/confidence, deduplicates noise, and routes priority."""

    name = "triage_agent"

    def run(
        self, ctx: InvestigationContext, _: Session, __: AgentReasoningProvider
    ) -> AgentStepOutput:
        max_sev = max(
            (_SEVERITY_SCORE_MAP.get(a.get("severity_label", "medium"), 55.0) for a in ctx.alerts),
            default=30.0,
        )
        avg_conf = sum(a.get("confidence", 0.5) for a in ctx.alerts) / max(len(ctx.alerts), 1)
        has_deception = any(bool(ev.get("is_deception")) for ev in ctx.events)
        has_injection = any(bool(ev.get("injection_suspected")) for ev in ctx.events)

        high_priority = (
            max_sev >= 55.0
            or len(ctx.alerts) >= 2
            or has_deception
            or has_injection
            or ctx.case_severity in {"high", "critical"}
        )
        ctx.routing_tier = "full_investigation" if high_priority else "triage_only"

        evidence_ids = [ev["event_id"] for ev in ctx.events[:5]]
        conclusion = StructuredConclusion(
            finding=(
                f"Case routed to {ctx.routing_tier} "
                f"({len(ctx.alerts)} alert(s), max_severity_score={max_sev})."
            ),
            supporting_evidence_ids=evidence_ids,
            explanation=(
                "Priority determined deterministically from alert count, severity, "
                "deception triggers, and injection indicators."
            ),
            confidence=round(avg_conf, 3),
            alternative_explanations=["Benign administrative scanning or authorized testing"],
            missing_evidence=[] if evidence_ids else ["No linked events found for case"],
            recommended_next_step=(
                "Proceed to full multi-agent investigation"
                if high_priority
                else "Monitor and close if no further alerts appear"
            ),
        )
        ctx.all_conclusions.append(conclusion)
        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=round(avg_conf, 3),
            uncertainty=round(1.0 - avg_conf, 3),
            summary=conclusion.finding,
            conclusions=[conclusion],
            data={"routing_tier": ctx.routing_tier, "alert_count": len(ctx.alerts)},
        )


class ThreatIntelAgent:
    """Enriches observables with verified vs unverified intel and MITRE ATT&CK metadata."""

    name = "threat_intel_agent"

    def run(
        self,
        ctx: InvestigationContext,
        session: Session,
        _: AgentReasoningProvider,
    ) -> AgentStepOutput:
        intel = ThreatIntelService(session)
        observables: list[str] = []
        for ev in ctx.events:
            for field in ("src_ip", "dst_ip", "domain", "file_hash"):
                if ev.get(field):
                    observables.append(str(ev[field]))

        verified, unverified = intel.lookup_observables(observables)
        ctx.verified_intel = [m.model_dump() for m in verified]
        ctx.unverified_intel = [m.model_dump() for m in unverified]

        techs = sorted(
            {t for det in ctx.detections for t in (det.get("mitre_techniques") or [])}
            | {t for m in verified for t in m.mitre_techniques}
        )
        ctx.mitre_details = intel.describe_techniques(techs)

        matched_ev_ids = [
            ev["event_id"]
            for ev in ctx.events
            if any(
                ev.get(f) in {m.indicator_value for m in verified + unverified}
                for f in ("src_ip", "dst_ip", "domain", "file_hash")
            )
        ] or [ev["event_id"] for ev in ctx.events[:3]]

        conclusions: list[StructuredConclusion] = []
        if verified or unverified or techs:
            conf = 0.9 if verified else (0.6 if unverified else 0.75)
            conclusions.append(
                StructuredConclusion(
                    finding=(
                        f"Threat intel matched {len(verified)} verified IOC(s), "
                        f"{len(unverified)} unverified claim(s), and "
                        f"{len(techs)} ATT&CK technique(s)."
                    ),
                    supporting_evidence_ids=matched_ev_ids,
                    explanation=(
                        "Verified internal/curated indicators are weighted higher than "
                        "unverified OSINT claims."
                    ),
                    confidence=conf,
                    alternative_explanations=["Shared CDN/cloud IP reassignment"],
                    missing_evidence=(
                        ["Independent confirmation for unverified external IOC claims"]
                        if unverified and not verified
                        else []
                    ),
                    recommended_next_step="Correlate IOC matches with host/process telemetry",
                )
            )
            ctx.all_conclusions.extend(conclusions)

        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=0.88 if verified else 0.7,
            uncertainty=0.12 if verified else 0.3,
            summary=(
                f"Enriched {len(set(observables))} observable(s); {len(techs)} ATT&CK technique(s)."
            ),
            conclusions=conclusions,
            data={
                "verified_count": len(verified),
                "unverified_count": len(unverified),
                "mitre_techniques": techs,
            },
        )


class BehaviourAnalysisAgent:
    """Detects behavioural sequences and deviations against historical entity baselines."""

    name = "behaviour_analysis_agent"

    def run(
        self,
        ctx: InvestigationContext,
        session: Session,
        _: AgentReasoningProvider,
    ) -> AgentStepOutput:
        ordered = sorted(ctx.events, key=lambda e: str(e.get("timestamp", "")))
        seq_types = [str(e.get("event_type", "")) for e in ordered]
        type_counts = Counter(seq_types)

        sequences_found: list[str] = []
        if "auth_failure" in type_counts and "auth_success" in type_counts:
            sequences_found.append("auth_failure_followed_by_success")
        if type_counts.get("port_scan", 0) >= 3:
            sequences_found.append("multi_port_reconnaissance_burst")
        if any(e.get("is_deception") for e in ordered):
            sequences_found.append("canary_deception_interaction")
        if "c2_beacon" in type_counts:
            sequences_found.append("periodic_c2_beaconing")

        # Historical baseline comparison per src_ip
        src_ips = {str(e["src_ip"]) for e in ordered if e.get("src_ip")}
        baseline_total = 0
        if src_ips:
            baseline_total = len(
                session.execute(select(EventRecord.event_id).where(EventRecord.src_ip.in_(src_ips)))
                .scalars()
                .all()
            )

        ev_ids = [e["event_id"] for e in ordered[:6]]
        conf = 0.9 if sequences_found else 0.65
        conclusion = StructuredConclusion(
            finding=(
                f"Detected behavioural pattern(s): {', '.join(sequences_found)}"
                if sequences_found
                else "Observed isolated anomalous events without multi-stage sequence."
            ),
            supporting_evidence_ids=ev_ids,
            explanation=(
                f"Evaluated chronological sequence of {len(ordered)} case event(s) against "
                f"{baseline_total} historical event(s) for involved source IPs."
            ),
            confidence=conf,
            alternative_explanations=["Automated vulnerability scanner or misconfigured service"],
            missing_evidence=(
                ["Endpoint process lineage on target host"]
                if not any(e.get("process_name") for e in ordered)
                else []
            ),
            recommended_next_step="Reconstruct full entity attack path in Investigation Agent",
        )
        ctx.all_conclusions.append(conclusion)
        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=conf,
            uncertainty=round(1.0 - conf, 3),
            summary=conclusion.finding,
            conclusions=[conclusion],
            data={"sequences": sequences_found, "historical_entity_events": baseline_total},
        )


class InvestigationAgent:
    """Reconstructs timelines, queries Knowledge Graph, and builds competing hypotheses."""

    name = "investigation_agent"

    def run(
        self,
        ctx: InvestigationContext,
        session: Session,
        llm: AgentReasoningProvider,
    ) -> AgentStepOutput:
        kg = KnowledgeGraphService(session)
        kg.sync_from_database()
        subgraph = kg.get_case_subgraph(ctx.case_id)
        ctx.graph_summary = subgraph.model_dump()

        ordered = sorted(ctx.events, key=lambda e: str(e.get("timestamp", "")))
        ctx.timeline = [
            TimelineEntry(
                timestamp=str(e["timestamp"]),
                event_id=str(e["event_id"]),
                source=str(e["source"]),
                event_type=str(e["event_type"]),
                summary=(
                    f"{e.get('src_ip') or e.get('host') or 'unknown'} -> "
                    f"{e.get('dst_ip') or e.get('domain') or 'local'} ({e.get('action')})"
                ),
            )
            for e in ordered
        ]

        ev_ids = [str(e["event_id"]) for e in ordered]
        has_compromise_signal = any(
            d.get("rule_id") == "sx-corr-002"
            or e.get("is_deception")
            or e.get("event_type") == "c2_beacon"
            for d in ctx.detections
            for e in ordered
        )
        h1_likelihood = 0.86 if has_compromise_signal else 0.62
        h2_likelihood = round(1.0 - h1_likelihood, 2)

        ctx.hypotheses = [
            Hypothesis(
                hypothesis_id="H1",
                statement=(
                    "Unauthorized adversarial activity or credential misuse across linked entities."
                ),
                supporting_evidence_ids=ev_ids[:5],
                contradicting_evidence_ids=[],
                likelihood=h1_likelihood,
            ),
            Hypothesis(
                hypothesis_id="H2",
                statement=(
                    "Authorized administrative activity or benign scanner misclassified by rules."
                ),
                supporting_evidence_ids=[],
                contradicting_evidence_ids=ev_ids[:3],
                likelihood=h2_likelihood,
            ),
        ]

        narrative = llm.synthesize_summary(
            role_instruction="Incident timeline & Knowledge Graph synthesis",
            context_snapshot={
                "case_id": ctx.case_id,
                "event_count": len(ordered),
                "detection_count": len(ctx.detections),
                "shared_entities": subgraph.shared_suspicious_entities,
                "mitre_techniques": [m["technique_id"] for m in ctx.mitre_details],
            },
        )
        conclusion = StructuredConclusion(
            finding=narrative,
            supporting_evidence_ids=ev_ids[:6],
            explanation=(
                f"Knowledge Graph linked {subgraph.node_count} node(s) and "
                f"{subgraph.edge_count} edge(s); "
                f"shared entities: {subgraph.shared_suspicious_entities}."
            ),
            confidence=h1_likelihood,
            alternative_explanations=[ctx.hypotheses[1].statement],
            missing_evidence=["Host forensic memory/disk artifacts"]
            if not has_compromise_signal
            else [],
            recommended_next_step="Compute calibrated multi-factor risk score",
        )
        ctx.all_conclusions.append(conclusion)

        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=h1_likelihood,
            uncertainty=h2_likelihood,
            summary=narrative,
            conclusions=[conclusion],
            data={
                "timeline_entries": len(ctx.timeline),
                "graph_nodes": subgraph.node_count,
                "shared_entities": subgraph.shared_suspicious_entities,
            },
        )


class RiskAssessmentAgent:
    """Computes explainable 7-factor SOC risk score and severity tier."""

    name = "risk_assessment_agent"

    def run(
        self,
        ctx: InvestigationContext,
        _: Session,
        __: AgentReasoningProvider,
    ) -> AgentStepOutput:
        max_sev = max(
            (
                _SEVERITY_SCORE_MAP.get(d.get("severity_label", "medium"), 55.0)
                for d in ctx.detections
            ),
            default=40.0,
        )
        avg_conf = sum(float(d.get("confidence", 0.6)) for d in ctx.detections) / max(
            len(ctx.detections), 1
        )
        has_deception = any(bool(e.get("is_deception")) for e in ctx.events)
        has_bastion_or_srv = any(
            str(e.get("host", "")).startswith("srv-")
            or str(e.get("asset_id", "")).startswith("decoy")
            for e in ctx.events
        )
        ml_scores = [
            float(d.get("score", 0.0)) for d in ctx.detections if d.get("detector_type") == "ml"
        ]

        asset_criticality = 85.0 if has_bastion_or_srv else 55.0
        threat_severity = max_sev
        event_confidence = round(avg_conf * 100.0, 2)
        exposure = (
            80.0 if any(e.get("dst_port") in {22, 445, 3389, 8443} for e in ctx.events) else 45.0
        )
        behavioural_anomaly = (
            max(ml_scores) if ml_scores else (82.0 if len(ctx.detections) >= 3 else 50.0)
        )
        historical_context = 75.0 if len(ctx.verified_intel) > 0 or has_deception else 40.0
        business_impact = 85.0 if has_bastion_or_srv or has_deception else 50.0

        total = round(
            0.18 * asset_criticality
            + 0.22 * threat_severity
            + 0.15 * event_confidence
            + 0.12 * exposure
            + 0.13 * behavioural_anomaly
            + 0.10 * historical_context
            + 0.10 * business_impact,
            2,
        )
        if total >= 80.0:
            tier = "critical"
        elif total >= 65.0:
            tier = "high"
        elif total >= 40.0:
            tier = "medium"
        else:
            tier = "low"

        rationale = [
            f"Threat severity factor={threat_severity} (weight 0.22)",
            f"Asset criticality={asset_criticality} (weight 0.18)",
            f"Event confidence={event_confidence} (weight 0.15)",
            f"Behavioural anomaly={behavioural_anomaly} (weight 0.13)",
        ]
        if has_deception:
            rationale.append(
                "Deception canary signal increased historical/business impact factors."
            )

        ctx.risk_breakdown = RiskBreakdown(
            asset_criticality=asset_criticality,
            threat_severity=threat_severity,
            event_confidence=event_confidence,
            exposure=exposure,
            behavioural_anomaly=behavioural_anomaly,
            historical_context=historical_context,
            business_impact=business_impact,
            total_risk_score=total,
            severity_tier=tier,
            rationale=rationale,
        )
        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=round(avg_conf, 3),
            uncertainty=round(1.0 - avg_conf, 3),
            summary=f"Calculated explainable risk score {total}/100 ({tier}).",
            data=ctx.risk_breakdown.model_dump(),
        )


class EvidenceVerificationAgent:
    """Deterministic gate verifying every claim against real DB event IDs & timestamps."""

    name = "evidence_verification_agent"

    def run(
        self,
        ctx: InvestigationContext,
        _: Session,
        __: AgentReasoningProvider,
    ) -> AgentStepOutput:
        verified: list[StructuredConclusion] = []
        rejected: list[StructuredConclusion] = []

        for claim in ctx.all_conclusions:
            cited = claim.supporting_evidence_ids
            if not cited:
                rejected_claim = claim.model_copy(
                    update={
                        "verification_status": "rejected_unsupported",
                        "verification_notes": "Claim cited zero supporting evidence IDs.",
                    }
                )
                rejected.append(rejected_claim)
                continue

            invalid_ids = [
                eid
                for eid in cited
                if eid not in ctx.valid_event_ids and eid not in ctx.valid_detection_ids
            ]
            if invalid_ids:
                rejected_claim = claim.model_copy(
                    update={
                        "verification_status": "rejected_unsupported",
                        "verification_notes": f"Fabricated or unknown evidence IDs: {invalid_ids}",
                    }
                )
                rejected.append(rejected_claim)
                continue

            # Verify referenced events have valid recorded timestamps
            missing_ts = [
                eid
                for eid in cited
                if eid in ctx.valid_event_ids and eid not in ctx.event_timestamps
            ]
            if missing_ts:
                downgraded = claim.model_copy(
                    update={
                        "verification_status": "downgraded_partial",
                        "confidence": min(claim.confidence, 0.5),
                        "verification_notes": f"Missing timestamp provenance for: {missing_ts}",
                    }
                )
                verified.append(downgraded)
                continue

            verified.append(
                claim.model_copy(
                    update={
                        "verification_status": "verified",
                        "verification_notes": (
                            f"Verified {len(cited)} evidence reference(s) and timestamps."
                        ),
                    }
                )
            )

        ctx.verified_conclusions = verified
        ctx.rejected_conclusions = rejected
        if rejected:
            ctx.escalated_to_human = True
            ctx.escalation_reasons.append(
                f"EvidenceVerificationAgent rejected {len(rejected)} unsupported claim(s)."
            )

        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=1.0 if not rejected else 0.6,
            uncertainty=0.0 if not rejected else 0.4,
            summary=(
                f"Verified {len(verified)} conclusion(s); "
                f"rejected {len(rejected)} unsupported claim(s)."
            ),
            data={"verified": len(verified), "rejected": len(rejected)},
        )


class ResponsePlanningAgent:
    """Recommends allow-listed containment options with rollback plans (never authorizes)."""

    name = "response_planning_agent"

    def run(
        self,
        ctx: InvestigationContext,
        _: Session,
        __: AgentReasoningProvider,
    ) -> AgentStepOutput:
        options: list[ProposedResponseOption] = []
        src_ips = sorted(
            {
                str(e["src_ip"])
                for e in ctx.events
                if e.get("src_ip") and not str(e["src_ip"]).startswith("10.")
            }
        )
        hosts = sorted({str(e["host"]) for e in ctx.events if e.get("host")})
        users = sorted(
            {
                str(e["user"])
                for e in ctx.events
                if e.get("user") and not str(e["user"]).startswith("canary")
            }
        )

        if src_ips:
            options.append(
                ProposedResponseOption(
                    action_type="block_ip",
                    target=src_ips[0],
                    impact_level="medium",
                    permitted_by_catalog=True,
                    rollback_plan=f"Remove firewall/perimeter block rule for {src_ips[0]}",
                    rationale="External IP associated with correlated suspicious activity.",
                )
            )
        if users and any(d.get("rule_id") == "sx-corr-002" for d in ctx.detections):
            options.append(
                ProposedResponseOption(
                    action_type="disable_user",
                    target=users[0],
                    impact_level="high",
                    permitted_by_catalog=True,
                    rollback_plan=(
                        f"Re-enable directory account {users[0]} after credential rotation"
                    ),
                    rationale="Account involved in brute-force-to-success sequence.",
                )
            )
        if hosts and ctx.risk_breakdown and ctx.risk_breakdown.total_risk_score >= 75.0:
            options.append(
                ProposedResponseOption(
                    action_type="isolate_host",
                    target=hosts[0],
                    impact_level="high",
                    permitted_by_catalog=True,
                    rollback_plan=f"Restore network ACL for endpoint {hosts[0]}",
                    rationale="High-risk incident involving host telemetry.",
                )
            )

        options.append(
            ProposedResponseOption(
                action_type="create_ticket",
                target=ctx.case_id,
                impact_level="low",
                permitted_by_catalog=True,
                rollback_plan="Close or archive SOC incident ticket",
                rationale="Ensure operational analyst handoff regardless of automated containment.",
            )
        )
        ctx.proposed_actions = options
        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=0.85,
            uncertainty=0.15,
            summary=(
                f"Proposed {len(options)} allow-listed response option(s) "
                "pending policy/twin review."
            ),
            data={"proposed_count": len(options)},
        )


class DetectionImprovementAgent:
    """Identifies detection gaps and false-positive trends from case feedback."""

    name = "detection_improvement_agent"

    def run(
        self,
        ctx: InvestigationContext,
        session: Session,
        _: AgentReasoningProvider,
    ) -> AgentStepOutput:
        fp_count = len(
            session.execute(
                select(AnalystFeedbackRecord).where(
                    AnalystFeedbackRecord.verdict == "false_positive"
                )
            )
            .scalars()
            .all()
        )
        unmapped_events = [
            e["event_id"]
            for e in ctx.events
            if not any(d.get("event_id") == e["event_id"] for d in ctx.detections)
        ]
        suggestions: list[str] = []
        if fp_count > 0:
            suggestions.append(
                f"Review {fp_count} historical false-positive feedback record(s) for rule tuning."
            )
        if unmapped_events:
            suggestions.append(
                f"{len(unmapped_events)} case event(s) had no direct rule match; "
                "evaluate coverage gaps."
            )
        if not suggestions:
            suggestions.append("Current Sigma rules covered all observed case attack indicators.")

        return AgentStepOutput(
            agent_name=self.name,
            execution_state=AgentExecutionState.COMPLETED,
            confidence=0.8,
            uncertainty=0.2,
            summary="; ".join(suggestions),
            data={"suggestions": suggestions, "fp_feedback_count": fp_count},
        )
