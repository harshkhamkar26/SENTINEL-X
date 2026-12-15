"""Integration tests for Knowledge Graph path reconstruction and 8-agent investigation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_knowledge_graph_and_multi_agent_investigation_pipeline(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    suite = SyntheticEventGenerator(seed=21).generate_mixed_suite()
    assert (
        client.post("/api/v1/events/ingest", headers=analyst_headers, json=suite).status_code == 200
    )
    assert client.post("/api/v1/detection/run", headers=analyst_headers).status_code == 200

    # Sync Knowledge Graph and inspect risky assets + paths
    sync_resp = client.post("/api/v1/graph/sync", headers=analyst_headers)
    assert sync_resp.status_code == 200
    assert sync_resp.json()["nodes"] > 0
    assert sync_resp.json()["edges"] > 0

    risky = client.get("/api/v1/graph/risky-assets", headers=analyst_headers).json()
    assert len(risky) > 0

    paths = client.get(
        "/api/v1/graph/paths?source=198.51.100.77&target=srv-bastion-01",
        headers=analyst_headers,
    ).json()
    assert len(paths) >= 1
    assert paths[0]["hops"] >= 2

    # Run multi-agent investigation on correlated brute-force / C2 case
    cases = client.get("/api/v1/cases", headers=analyst_headers).json()
    target_case = next(
        c
        for c in cases
        if "198.51.100.77" in c["title"] or c["severity_label"] in {"high", "critical"}
    )
    case_id = target_case["case_id"]

    case_graph = client.get(f"/api/v1/graph/cases/{case_id}", headers=analyst_headers).json()
    assert case_graph["node_count"] >= 3

    inv_resp = client.post(
        f"/api/v1/investigations/run/{case_id}",
        headers=analyst_headers,
    )
    assert inv_resp.status_code == 200, inv_resp.text
    report = inv_resp.json()

    assert report["routing_tier"] == "full_investigation"
    assert len(report["agent_runs"]) == 8
    assert report["verified_claim_count"] >= 3
    assert report["rejected_claim_count"] == 0
    assert len(report["timeline"]) >= 1
    assert len(report["hypotheses"]) == 2
    assert report["risk_score"] > 0
    assert "asset_criticality" in report["risk_breakdown"]
    assert len(report["recommended_actions"]) >= 1

    # Verify stored investigation reports endpoint
    saved = client.get(f"/api/v1/investigations/{case_id}", headers=analyst_headers).json()
    assert len(saved) == 1
    assert saved[0]["report_id"] == report["report_id"]

    # Audit chain remains completely valid
    assert client.get("/api/v1/audit/verify", headers=analyst_headers).json()["valid"] is True
