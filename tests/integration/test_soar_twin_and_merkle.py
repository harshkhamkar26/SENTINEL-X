"""Integration and security tests for Digital Twin, Policy Engine, SOAR, and Merkle Audit."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_digital_twin_policy_approval_soar_rollback_and_merkle(
    client: TestClient,
    analyst_headers: dict[str, str],
    responder_headers: dict[str, str],
    admin_headers: dict[str, str],
) -> None:
    suite = SyntheticEventGenerator(seed=55).generate_mixed_suite()
    assert (
        client.post("/api/v1/events/ingest", headers=analyst_headers, json=suite).status_code == 200
    )
    assert client.post("/api/v1/detection/run", headers=analyst_headers).status_code == 200
    cases = client.get("/api/v1/cases", headers=analyst_headers).json()
    case_id = cases[0]["case_id"]

    # 1. Digital Twin compares blast radius of isolate_host vs external block_ip
    twin_iso = client.post(
        "/api/v1/twin/simulate",
        headers=analyst_headers,
        json={"action_type": "isolate_host", "target": "srv-bastion-01"},
    ).json()
    twin_blk = client.post(
        "/api/v1/twin/simulate",
        headers=analyst_headers,
        json={"action_type": "block_ip", "target": "203.0.113.45"},
    ).json()
    assert twin_iso["operational_impact_score"] > twin_blk["operational_impact_score"]
    assert "db-core-01" in twin_iso["affected_assets"]

    # 2. Disallowed destructive action is denied (fail closed) and cannot be approved/executed
    denied = client.post(
        "/api/v1/policy/evaluate",
        headers=analyst_headers,
        json={"case_id": case_id, "action_type": "wipe_disk", "target": "srv-bastion-01"},
    )
    assert denied.status_code == 200
    denied_id = denied.json()["approval_id"]
    assert denied.json()["policy_decision"] == "denied"
    assert (
        client.post(
            f"/api/v1/approvals/{denied_id}/decide",
            headers=responder_headers,
            json={"approved": True},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/v1/soar/execute/{denied_id}",
            headers=responder_headers,
            json={"dry_run": True},
        ).status_code
        == 403
    )

    # 3. High-impact isolate_host requires approval; unapproved execute is blocked (403)
    eval_iso = client.post(
        "/api/v1/policy/evaluate",
        headers=analyst_headers,
        json={"case_id": case_id, "action_type": "isolate_host", "target": "srv-bastion-01"},
    ).json()
    approval_id = eval_iso["approval_id"]
    assert eval_iso["policy_decision"] == "approval_required"
    assert eval_iso["approval_status"] == "pending"

    assert (
        client.post(
            f"/api/v1/soar/execute/{approval_id}",
            headers=responder_headers,
            json={"dry_run": True},
        ).status_code
        == 403
    )

    # Analyst cannot approve (separation of duties)
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=analyst_headers,
            json={"approved": True},
        ).status_code
        == 403
    )

    # Responder approves -> executes -> idempotent repeat -> rollback
    decide_resp = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=responder_headers,
        json={"approved": True},
    )
    assert decide_resp.status_code == 200
    assert decide_resp.json()["approval_status"] == "approved"

    exec_resp = client.post(
        f"/api/v1/soar/execute/{approval_id}",
        headers=responder_headers,
        json={"dry_run": True},
    )
    assert exec_resp.status_code == 200
    action_id = exec_resp.json()["action_id"]
    assert exec_resp.json()["status"] == "executed"

    # Idempotent re-execute returns same action_id
    exec_again = client.post(
        f"/api/v1/soar/execute/{approval_id}",
        headers=responder_headers,
        json={"dry_run": True},
    )
    assert exec_again.status_code == 200
    assert exec_again.json()["action_id"] == action_id

    rb_resp = client.post(
        f"/api/v1/soar/rollback/{action_id}",
        headers=responder_headers,
    )
    assert rb_resp.status_code == 200
    assert rb_resp.json()["status"] == "rolled_back"
    assert rb_resp.json()["rollback_status"] == "completed"

    # 4. Low-impact ticket is auto-permitted
    ticket_eval = client.post(
        "/api/v1/policy/evaluate",
        headers=analyst_headers,
        json={"case_id": case_id, "action_type": "create_ticket", "target": case_id},
    ).json()
    assert ticket_eval["policy_decision"] == "auto_permitted"
    assert ticket_eval["approval_status"] == "approved"

    # 5. Merkle batch anchor and verification over hash-chained audit logs
    anchor = client.post("/api/v1/audit/merkle/anchor", headers=admin_headers)
    assert anchor.status_code == 200
    anchor_id = anchor.json()["anchor_id"]
    assert anchor.json()["record_count"] >= 5

    verify_anchor = client.get(
        f"/api/v1/audit/merkle/verify/{anchor_id}",
        headers=analyst_headers,
    )
    assert verify_anchor.status_code == 200
    assert verify_anchor.json()["verified"] is True

    assert client.get("/api/v1/audit/verify", headers=analyst_headers).json()["valid"] is True
