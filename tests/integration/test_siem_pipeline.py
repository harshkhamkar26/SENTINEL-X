"""Integration tests for multi-format upload, Sigma detection, correlation, cases, and feedback."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_upload_zeek_csv_and_run_correlated_case_pipeline(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    # 1. Upload Zeek TSV conn.log
    zeek_tsv = (
        "#separator \\x09\n"
        "#unset_field\t-\n"
        "#path\tconn\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n"
        "1765792800.0\tC101\t10.10.1.10\t50100\t198.51.100.10\t443\ttcp\tSF\n"
    )
    upload_resp = client.post(
        "/api/v1/ingestion/upload",
        headers=analyst_headers,
        json={"format": "zeek", "content": zeek_tsv, "source_name": "conn.log"},
    )
    assert upload_resp.status_code == 200, upload_resp.text
    assert upload_resp.json()["ingest"]["accepted"] == 1

    # 2. Ingest mixed synthetic attack suite and run detection + correlation
    suite = SyntheticEventGenerator(seed=11).generate_mixed_suite()
    ingest_resp = client.post("/api/v1/events/ingest", headers=analyst_headers, json=suite)
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["accepted"] == len(suite)

    det_resp = client.post("/api/v1/detection/run", headers=analyst_headers)
    assert det_resp.status_code == 200, det_resp.text
    summary = det_resp.json()
    assert summary["detections_created"] >= 5
    assert summary["alerts_created"] >= 3
    assert summary["cases_created"] >= 2

    # 3. Verify idempotency: running detection again produces 0 duplicate detections
    det_again = client.post("/api/v1/detection/run", headers=analyst_headers)
    assert det_again.status_code == 200
    assert det_again.json()["detections_created"] == 0

    # 4. Inspect cases & provenance-linked evidence
    cases = client.get("/api/v1/cases", headers=analyst_headers).json()
    assert len(cases) >= 2
    case_id = cases[0]["case_id"]
    evidence = client.get(f"/api/v1/cases/{case_id}/evidence", headers=analyst_headers).json()
    assert len(evidence) >= 1
    assert evidence[0]["event_id"] is not None
    assert evidence[0]["detection_id"] is not None

    # 5. Submit analyst feedback on an alert and verify rule registration
    alerts = client.get("/api/v1/alerts", headers=analyst_headers).json()
    fb_resp = client.post(
        f"/api/v1/alerts/{alerts[0]['alert_id']}/feedback",
        headers=analyst_headers,
        json={"verdict": "true_positive", "notes": "Confirmed brute force in lab"},
    )
    assert fb_resp.status_code == 200
    assert fb_resp.json()["verdict"] == "true_positive"

    custom_rule = """
title: Custom Suspicious SSH Port
id: sx-custom-100
status: experimental
level: low
tags:
  - attack.t1021
logsource:
  category: network
detection:
  selection:
    dst_port: 2222
  condition: selection
"""
    rule_resp = client.post(
        "/api/v1/rules",
        headers=analyst_headers,
        json={"yaml_content": custom_rule},
    )
    assert rule_resp.status_code == 201
    assert rule_resp.json()["mitre_techniques"] == ["T1021"]

    verify = client.get("/api/v1/audit/verify", headers=analyst_headers).json()
    assert verify["valid"] is True
