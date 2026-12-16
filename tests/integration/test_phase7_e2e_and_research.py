"""End-to-end Phase 7 tests covering full lifecycle and reproducible RQ1-RQ5 benchmarks."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.evaluation.benchmarks import run_research_evaluation
from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_rq1_to_rq5_research_evaluation_is_reproducible() -> None:
    report = run_research_evaluation(seed=42)
    assert report.total_events >= 30
    assert len(report.rq_results) == 5
    by_id = {r.rq_id: r for r in report.rq_results}

    assert by_id["RQ1"].sentinelx_metrics["reconstructed_paths"] >= 1
    assert by_id["RQ2"].sentinelx_metrics["rejected_unsupported_claims"] == 2
    assert (
        by_id["RQ3"].sentinelx_metrics["operational_impact"]
        < by_id["RQ3"].baseline_metrics["operational_impact"]
    )
    assert by_id["RQ4"].sentinelx_metrics["candidate_status"] == "pending_approval"
    assert by_id["RQ5"].sentinelx_metrics["agent_count"] == 8


def test_full_end_to_end_soc_workflow(
    client: TestClient,
    analyst_headers: dict[str, str],
    responder_headers: dict[str, str],
    admin_headers: dict[str, str],
) -> None:
    # 1. Ingest mixed synthetic telemetry
    suite = SyntheticEventGenerator(seed=123).generate_mixed_suite()
    ingest = client.post("/api/v1/events/ingest", headers=analyst_headers, json=suite)
    assert ingest.status_code == 200
    assert ingest.json()["accepted"] == len(suite)

    # 2. Run Sigma + correlation detection
    detect = client.post("/api/v1/detection/run", headers=analyst_headers)
    assert detect.status_code == 200
    assert detect.json()["cases_created"] >= 2

    # 3. Investigate highest-severity case with all 8 agents
    cases = client.get("/api/v1/cases", headers=analyst_headers).json()
    case_id = cases[0]["case_id"]
    inv = client.post(
        f"/api/v1/investigations/run/{case_id}?force_full=true",
        headers=analyst_headers,
    )
    assert inv.status_code == 200
    assert inv.json()["verified_claim_count"] >= 3

    # 4. Policy gate -> Digital Twin -> Human Approval -> SOAR Dry-Run -> Rollback
    eval_res = client.post(
        "/api/v1/policy/evaluate",
        headers=analyst_headers,
        json={"case_id": case_id, "action_type": "block_ip", "target": "203.0.113.45"},
    ).json()
    approval_id = eval_res["approval_id"]
    client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=responder_headers,
        json={"approved": True},
    )
    exec_res = client.post(
        f"/api/v1/soar/execute/{approval_id}",
        headers=responder_headers,
        json={"dry_run": True},
    ).json()
    assert exec_res["status"] == "executed"

    # 5. Posture assessment, Merkle anchor, and full audit verification
    posture = client.get("/api/v1/posture/assessment", headers=analyst_headers).json()
    assert posture["audit_chain_valid"] is True

    anchor = client.post("/api/v1/audit/merkle/anchor", headers=admin_headers).json()
    assert (
        client.get(
            f"/api/v1/audit/merkle/verify/{anchor['anchor_id']}", headers=analyst_headers
        ).json()["verified"]
        is True
    )
    assert client.get("/api/v1/audit/verify", headers=analyst_headers).json()["valid"] is True

    # 6. Seed synthetic endpoint & React SPA serving
    seed_resp = client.post("/api/v1/events/seed-synthetic?seed=9", headers=analyst_headers)
    assert seed_resp.status_code == 200
    assert seed_resp.json()["accepted"] >= 10

    spa_resp = client.get("/")
    assert spa_resp.status_code == 200
    assert "SENTINEL-X" in spa_resp.text

    # 7. Unified dashboard snapshot & full grounded Knowledge Graph
    snap_resp = client.get("/api/v1/dashboard/snapshot", headers=analyst_headers)
    assert snap_resp.status_code == 200
    snap = snap_resp.json()
    assert snap["counts"]["cases"] >= 2
    assert len(snap["full_graph"]["evidence_events"]) >= 1
    assert len(snap["soar_actions"]) >= 1

    full_graph_resp = client.get("/api/v1/graph/full", headers=analyst_headers)
    assert full_graph_resp.status_code == 200
    assert full_graph_resp.json()["node_count"] >= 5

    # 8. Precision incident localization & unified resolution brief
    assert snap["cases"]
    first_case_id = snap["cases"][0]["case_id"]
    assert first_case_id in snap["precision_briefs"]
    brief = snap["precision_briefs"][first_case_id]
    assert "system_localization" in brief
    assert "problem_sets" in brief
    assert "twin_containment_options" in brief

    brief_resp = client.get(
        f"/api/v1/dashboard/cases/{first_case_id}/precision-brief",
        headers=analyst_headers,
    )
    assert brief_resp.status_code == 200
    assert brief_resp.json()["case_id"] == first_case_id
