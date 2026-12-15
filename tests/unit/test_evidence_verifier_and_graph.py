"""Unit tests for EvidenceVerificationAgent rejection and Knowledge Graph paths."""

from __future__ import annotations

from sentinelx.agents.llm_provider import DeterministicEvidenceProvider
from sentinelx.agents.schemas import InvestigationContext, StructuredConclusion
from sentinelx.agents.specialized import EvidenceVerificationAgent


def test_evidence_verification_rejects_fabricated_and_empty_claims() -> None:
    ctx = InvestigationContext(
        case_id="case-1",
        case_title="Test Case",
        case_severity="high",
        valid_event_ids={"ev-real-1"},
        valid_detection_ids={"det-real-1"},
        event_timestamps={"ev-real-1": "2026-12-15T10:00:00+00:00"},
        all_conclusions=[
            StructuredConclusion(
                finding="Valid claim supported by real event",
                supporting_evidence_ids=["ev-real-1"],
                explanation="Observed real event",
                confidence=0.9,
                recommended_next_step="Continue",
            ),
            StructuredConclusion(
                finding="Fabricated claim citing nonexistent ID",
                supporting_evidence_ids=["ev-hallucinated-999"],
                explanation="AI hallucination",
                confidence=0.95,
                recommended_next_step="Isolate",
            ),
            StructuredConclusion(
                finding="Unsupported claim with no evidence",
                supporting_evidence_ids=[],
                explanation="Guess",
                confidence=0.7,
                recommended_next_step="Block",
            ),
        ],
    )

    verifier = EvidenceVerificationAgent()
    out = verifier.run(ctx, None, DeterministicEvidenceProvider())  # type: ignore[arg-type]

    assert out.data["verified"] == 1
    assert out.data["rejected"] == 2
    assert len(ctx.verified_conclusions) == 1
    assert len(ctx.rejected_conclusions) == 2
    assert ctx.escalated_to_human is True
