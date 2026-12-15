# SENTINEL-X API Specification

Base Prefix: `/api/v1`  
Authentication: Bearer JWT (`Authorization: Bearer <token>`) with RBAC roles (`analyst`, `responder`, `manager`, `admin`).

## Phase 1 — Foundation
- `GET /health` (Public) — Service readiness and DB connectivity check.
- `POST /api/v1/auth/token` (Public) — OAuth2 password-form authentication returning signed JWT.
- `GET /api/v1/auth/me` (Authenticated) — Current user profile and role.
- `POST /api/v1/auth/users` (`admin`) — Provision user with Argon2id password hash.
- `POST /api/v1/events/ingest` (`analyst`, `admin`) — Validate, OCSF-normalize, deduplicate, and quarantine invalid items.
- `GET /api/v1/events`, `GET /api/v1/events/{event_id}`, `GET /api/v1/events/quarantine` — Query canonical and quarantined events.
- `GET /api/v1/audit`, `GET /api/v1/audit/verify` — Query append-only audit trail and verify SHA-256 hash chain.

## Phase 2 — SIEM Core
- `POST /api/v1/ingestion/upload` (`analyst`, `admin`) — Multi-format (`json`, `csv`, `zeek`) upload + optional detection pass.
- `GET /api/v1/rules`, `POST /api/v1/rules` — List or register versioned Sigma YAML rules with MITRE ATT&CK tags.
- `POST /api/v1/detection/run` (`analyst`, `admin`) — Run Sigma rules + sliding-window correlation.
- `GET /api/v1/detections`, `GET /api/v1/alerts`, `POST /api/v1/alerts/{alert_id}/feedback` — Inspect detections/alerts and record analyst verdicts.
- `GET /api/v1/cases`, `GET /api/v1/cases/{case_id}`, `PATCH /api/v1/cases/{case_id}`, `GET /api/v1/cases/{case_id}/evidence` — Case lifecycle and provenance-linked evidence.

## Phase 3 — ML Intelligence
- `POST /api/v1/ml/train` (`analyst`, `admin`) — Grouped holdout training (`RandomForestClassifier` + `IsolationForest`), F1 threshold optimization, and SHAP baseline.
- `POST /api/v1/ml/score` (`analyst`, `admin`) — Score events with top-3 SHAP feature attributions.
- `GET /api/v1/ml/models`, `GET /api/v1/ml/drift` — Model registry and PSI feature drift monitoring.

## Phase 4 — Knowledge Graph & Multi-Agent Investigation
- `POST /api/v1/graph/sync`, `GET /api/v1/graph/cases/{case_id}`, `GET /api/v1/graph/paths`, `GET /api/v1/graph/risky-assets` — Relational Knowledge Graph + NetworkX attack-path reconstruction.
- `POST /api/v1/investigations/run/{case_id}`, `GET /api/v1/investigations/{case_id}` — 8-agent deterministic orchestrator with `EvidenceVerificationAgent` gate and 7-factor explainable risk scoring.

## Phase 5 — Digital Twin, Policy, SOAR & Merkle Anchoring
- `GET /api/v1/twin/snapshot`, `POST /api/v1/twin/simulate` — Synthetic Digital Twin what-if blast-radius simulation.
- `POST /api/v1/policy/evaluate`, `GET /api/v1/approvals`, `POST /api/v1/approvals/{approval_id}/decide` — Fail-closed allow-list policy engine and human approval workflow.
- `POST /api/v1/soar/execute/{approval_id}`, `POST /api/v1/soar/rollback/{action_id}` — Idempotent dry-run/lab SOAR execution and rollback.
- `POST /api/v1/audit/merkle/anchor`, `GET /api/v1/audit/merkle/anchors`, `GET /api/v1/audit/merkle/verify/{anchor_id}`, `GET /api/v1/audit/merkle/proof/{seq}` — Pluggable Merkle/blockchain batch anchoring (`local_hmac`, `file_ledger`, `evm_rpc`) and per-record inclusion proofs.

## Phase 6 — Predictive Intel, Self-Improvement, Validation & Posture
- `GET /api/v1/predictive/risk`, `GET /api/v1/predictive/backtest` — Entity risk forecasts with 95% confidence intervals and holdout baseline comparison.
- `GET /api/v1/improvement/report` — Feedback-driven rule evaluation and gated candidate proposals (`pending_approval`).
- `POST /api/v1/validation/run` — Synthetic attack replay and MITRE ATT&CK coverage gap reporting.
- `GET /api/v1/posture/assessment`, `GET /api/v1/reports/executive` — NIST CSF 2.0 / NIST AI RMF posture scores and executive report.
