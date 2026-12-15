"""Integration tests for Phase 3 ML training, SHAP scoring, model registry, and PSI drift."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinelx.synthetic.generator import SyntheticEventGenerator


def test_ml_train_score_explain_and_drift_pipeline(
    client: TestClient,
    analyst_headers: dict[str, str],
) -> None:
    gen = SyntheticEventGenerator(seed=99)
    dataset = []
    dataset.extend(gen.generate_normal_traffic(count=15))
    dataset.extend(gen.generate_port_scan(ports=[21, 22, 23, 80, 443, 445, 3389, 8080]))
    dataset.extend(gen.generate_brute_force(failures=5))
    dataset.extend(gen.generate_c2_beacon(count=4))
    dataset.extend(gen.generate_canary_deception())

    ingest_resp = client.post("/api/v1/events/ingest", headers=analyst_headers, json=dataset)
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["accepted"] == len(dataset)

    # Train model
    train_resp = client.post(
        "/api/v1/ml/train",
        headers=analyst_headers,
        json={"model_name": "sx-test-rf"},
    )
    assert train_resp.status_code == 201, train_resp.text
    report = train_resp.json()
    assert report["version"] == 1
    assert 0.2 <= report["threshold"] <= 0.85
    assert "f1" in report["metrics"]
    assert "pr_auc" in report["metrics"]

    # Score events and verify SHAP attributions
    score_resp = client.post(
        "/api/v1/ml/score",
        headers=analyst_headers,
        json={"create_detections": True},
    )
    assert score_resp.status_code == 200, score_resp.text
    scores = score_resp.json()
    assert len(scores) == len(dataset)
    assert len(scores[0]["top_attributions"]) == 3
    assert any(s["predicted_malicious"] for s in scores)

    # Registry & drift endpoints
    models_resp = client.get("/api/v1/ml/models", headers=analyst_headers)
    assert models_resp.status_code == 200
    assert len(models_resp.json()) == 1

    drift_resp = client.get("/api/v1/ml/drift", headers=analyst_headers)
    assert drift_resp.status_code == 200
    drift = drift_resp.json()
    assert drift["evaluated_samples"] == len(dataset)
    assert len(drift["features"]) > 0
