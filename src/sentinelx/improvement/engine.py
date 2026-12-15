"""Controlled self-improving detection feedback and candidate rule evaluation."""

from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.db.models import (
    AnalystFeedbackRecord,
    DetectionRecord,
    DetectionRuleRecord,
    EventRecord,
)
from sentinelx.detection.sigma import evaluate_sigma_rule, parse_sigma_rule


class RuleEffectivenessStat(BaseModel):
    """Per-rule detection and analyst feedback effectiveness metrics."""

    rule_id: str
    title: str
    total_detections: int
    true_positives: int
    false_positives: int
    precision_estimate: float
    weak_rule_flagged: bool


class CandidateRuleProposal(BaseModel):
    """Unpromoted candidate rule adjustment evaluated against historical events."""

    target_rule_id: str
    proposal_summary: str
    candidate_status: str = "pending_approval"
    historical_matches_before: int
    historical_matches_after: int
    false_positive_reduction: int


class DetectionImprovementReport(BaseModel):
    """Controlled improvement summary (never auto-deploys rules)."""

    rules_evaluated: int
    feedback_records_analyzed: int
    rule_stats: list[RuleEffectivenessStat]
    candidate_proposals: list[CandidateRuleProposal]


class DetectionImprovementService:
    """Analyzes rule performance and evaluates candidate refinements on history."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def generate_report(self) -> DetectionImprovementReport:
        """Evaluate Sigma rule metrics, flag noisy rules, and propose gated refinements."""
        rules = list(self._session.execute(select(DetectionRuleRecord)).scalars().all())
        detections = list(self._session.execute(select(DetectionRecord)).scalars().all())
        feedback = list(self._session.execute(select(AnalystFeedbackRecord)).scalars().all())
        events = list(self._session.execute(select(EventRecord)).scalars().all())

        dets_by_rule: dict[str, int] = defaultdict(int)
        for d in detections:
            dets_by_rule[d.rule_id] += 1

        tp_by_rule: dict[str, int] = defaultdict(int)
        fp_by_rule: dict[str, int] = defaultdict(int)
        for fb in feedback:
            rid = fb.rule_id or "unassigned"
            if fb.verdict == "true_positive":
                tp_by_rule[rid] += 1
            elif fb.verdict == "false_positive":
                fp_by_rule[rid] += 1

        stats: list[RuleEffectivenessStat] = []
        proposals: list[CandidateRuleProposal] = []

        event_dicts = [
            {
                "event_id": e.event_id,
                "event_type": e.event_type,
                "src_ip": e.src_ip,
                "dst_port": e.dst_port,
                "process_name": e.process_name,
                "is_deception": e.is_deception,
                "injection_suspected": e.injection_suspected,
                "action": e.action,
            }
            for e in events
        ]

        for r in rules:
            total = dets_by_rule[r.rule_id]
            tp = tp_by_rule[r.rule_id]
            fp = fp_by_rule[r.rule_id]
            reviewed = tp + fp
            prec = round(tp / reviewed, 4) if reviewed > 0 else 1.0
            weak = reviewed >= 1 and prec < 0.75

            stats.append(
                RuleEffectivenessStat(
                    rule_id=r.rule_id,
                    title=r.title,
                    total_detections=total,
                    true_positives=tp,
                    false_positives=fp,
                    precision_estimate=prec,
                    weak_rule_flagged=weak,
                )
            )

            if weak and r.yaml_content:
                parsed = parse_sigma_rule(r.yaml_content)
                before_hits = sum(1 for ed in event_dicts if evaluate_sigma_rule(parsed, ed)[0])
                # Candidate refinement: exclude explicitly allowed benign health-check actions
                candidate_yaml = (
                    f"{r.yaml_content}\n"
                    if "filter_allowed" in r.yaml_content
                    else r.yaml_content.replace(
                        f"condition: {parsed.detection['condition']}",
                        f"  filter_allowed:\n    action: allowed\n"
                        f"  condition: {parsed.detection['condition']} and not filter_allowed",
                    )
                )
                try:
                    cand_rule = parse_sigma_rule(candidate_yaml)
                    after_hits = sum(
                        1 for ed in event_dicts if evaluate_sigma_rule(cand_rule, ed)[0]
                    )
                except ValueError:
                    after_hits = before_hits

                proposals.append(
                    CandidateRuleProposal(
                        target_rule_id=r.rule_id,
                        proposal_summary=(
                            f"Filter 'action: allowed' noise on rule '{r.rule_id}' "
                            f"(observed {fp} false positive(s)); requires human sign-off."
                        ),
                        candidate_status="pending_approval",
                        historical_matches_before=before_hits,
                        historical_matches_after=after_hits,
                        false_positive_reduction=max(0, before_hits - after_hits),
                    )
                )

        return DetectionImprovementReport(
            rules_evaluated=len(rules),
            feedback_records_analyzed=len(feedback),
            rule_stats=stats,
            candidate_proposals=proposals,
        )
