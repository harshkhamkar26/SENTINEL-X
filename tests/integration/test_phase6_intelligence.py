"""Integration tests for Phase 6 predictive intel, self-improvement, validation, and posture."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_predictive_improvement_validation_and_posture_endpoints(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    suite = SyntheticEventGenerator(seed=77).generate_mixed_suite()
    assert (
        client.post("/api/v1/events/ingest", headers=analyst_headers, json=suite).status_code == 200
    )
    assert client.post("/api/v1/detection/run", headers=analyst_headers).status_code == 200

    # Trigger false-positive feedback on an alert to test self-improvement candidate proposal
    alerts = client.get("/api/v1/alerts", headers=analyst_headers).json()
    assert len(alerts) > 0
    client.post(
        f"/api/v1/alerts/{alerts[0]['alert_id']}/feedback",
        headers=analyst_headers,
        json={
            "verdict": "false_positive",
            "rule_id": "sx-sigma-001",
            "notes": "Authorized scanner",
        },
    )

    # 1. Predictive risk + holdout backtest
    pred = client.get("/api/v1/predictive/risk", headers=analyst_headers)
    assert pred.status_code == 200
    pred_body = pred.json()
    assert pred_body["evaluated_events"] == len(suite)
    assert len(pred_body["elevated_entities"]) >= 1
    first_ent = pred_body["elevated_entities"][0]
    assert first_ent["ci_low"] <= first_ent["predicted_risk_score"] <= first_ent["ci_high"]

    backtest = client.get("/api/v1/predictive/backtest", headers=analyst_headers)
    assert backtest.status_code == 200
    assert backtest.json()["holdout_samples"] >= 1

    # 2. Detection improvement report (candidates never auto-deployed)
    imp = client.get("/api/v1/improvement/report", headers=analyst_headers)
    assert imp.status_code == 200
    imp_body = imp.json()
    assert imp_body["feedback_records_analyzed"] == 1
    assert len(imp_body["candidate_proposals"]) >= 1
    assert imp_body["candidate_proposals"][0]["candidate_status"] == "pending_approval"

    # 3. Continuous validation & ATT&CK coverage
    val = client.post("/api/v1/validation/run", headers=analyst_headers)
    assert val.status_code == 200
    val_body = val.json()
    assert val_body["regression_passed"] is True
    assert val_body["scenarios_passed"] == val_body["scenarios_run"]
    assert "T1046" in val_body["covered_techniques"]

    # 4. NIST CSF 2.0 & AI RMF posture + executive report
    posture = client.get("/api/v1/posture/assessment", headers=analyst_headers)
    assert posture.status_code == 200
    posture_body = posture.json()
    assert posture_body["audit_chain_valid"] is True
    assert posture_body["overall_csf_score"] > 50
    assert posture_body["overall_ai_rmf_score"] > 50

    exec_rep = client.get("/api/v1/reports/executive", headers=analyst_headers)
    assert exec_rep.status_code == 200
    assert "SENTINEL-X Executive SOC Posture Report" in exec_rep.json()["markdown_summary"]
