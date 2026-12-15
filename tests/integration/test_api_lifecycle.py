"""End-to-end integration tests for health, auth, ingestion, quarantine, and audit APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_health_endpoint_reports_connected_db(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"


def test_auth_me_returns_authenticated_profile(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    resp = client.get("/api/v1/auth/me", headers=analyst_headers)
    assert resp.status_code == 200
    assert resp.json()["username"] == "analyst_test"
    assert resp.json()["role"] == "analyst"


def test_ingest_deduplicates_quarantines_and_audits(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    synthetic = SyntheticEventGenerator(seed=7).generate_mixed_suite()
    duplicate_event = dict(synthetic[0])
    malformed_event = {
        "timestamp": "not-a-timestamp",
        "source": "broken-collector",
        "source_type": "syslog",
        "event_type": "auth_failure",
        "src_ip": "invalid_ip",
    }

    payload = [*synthetic, duplicate_event, malformed_event]
    resp = client.post("/api/v1/events/ingest", headers=analyst_headers, json=payload)
    assert resp.status_code == 200, resp.text
    summary = resp.json()

    assert summary["accepted"] == len(synthetic)
    assert summary["deduplicated"] == 1
    assert summary["quarantined"] == 1

    # Re-submitting the first event must deduplicate against the database
    replay_resp = client.post(
        "/api/v1/events/ingest",
        headers=analyst_headers,
        json=synthetic[0],
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["deduplicated"] == 1
    assert replay_resp.json()["accepted"] == 0

    # Query events and verify filtering + single lookup
    events_resp = client.get("/api/v1/events?is_deception=true", headers=analyst_headers)
    assert events_resp.status_code == 200
    deception_data = events_resp.json()
    assert deception_data["total"] == 1
    deception_id = deception_data["items"][0]["event_id"]

    single_resp = client.get(f"/api/v1/events/{deception_id}", headers=analyst_headers)
    assert single_resp.status_code == 200
    assert single_resp.json()["event_type"] == "canary_access"

    # Missing event returns 404
    missing_resp = client.get("/api/v1/events/nonexistent-id", headers=analyst_headers)
    assert missing_resp.status_code == 404

    # Quarantine endpoint lists the malformed item
    quarantine_resp = client.get("/api/v1/events/quarantine", headers=analyst_headers)
    assert quarantine_resp.status_code == 200
    quarantined = quarantine_resp.json()
    assert len(quarantined) == 1
    assert quarantined[0]["source"] == "broken-collector"
    assert quarantined[0]["reason"] == "schema_validation_failed"

    # Audit log and hash-chain verification succeed across all operations
    audit_resp = client.get("/api/v1/audit", headers=analyst_headers)
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()) >= len(synthetic) + 1

    verify_resp = client.get("/api/v1/audit/verify", headers=analyst_headers)
    assert verify_resp.status_code == 200
    verify_body = verify_resp.json()
    assert verify_body["valid"] is True
    assert verify_body["checked_records"] == len(audit_resp.json())
