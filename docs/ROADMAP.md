# Development Roadmap

## Phase 0 — SEPM & Design (Completed)
- SRS and scope
- architecture
- UML
- threat model
- dataset plan
- Git workflow

## Phase 1 — Foundation (Completed)
- project structure (`pyproject.toml`, `.gitignore`, `.env.example`, CI)
- Python backend/API (FastAPI + RBAC + guardrails)
- configuration and structured logging with secret redaction
- database schema (SQLite WAL / PostgreSQL-ready + Knowledge Graph entity/edge tables)
- OCSF-aligned canonical event model, deduplication, and quarantine
- SHA-256 hash-chained tamper-evident audit trail
- synthetic event generator and automated test suite

## Phase 2 — SIEM Core (Completed)
- CSV/JSON/Zeek ingestion (`sentinelx.ingestion.adapters`)
- OCSF normalization & deduplication
- Sigma-compatible YAML rule engine (`sentinelx.detection.sigma`)
- multi-event correlation, alert/case management, provenance-linked evidence, and analyst feedback

## Phase 3 — ML Detection (Completed)
- causal feature engineering & grouped time-split pipeline (`sentinelx.ml.features`)
- RandomForest classifier + IsolationForest anomaly detector (`sentinelx.ml.pipeline`)
- precision-recall F1 threshold tuning, SHAP attributions, and PSI drift monitoring

## Phase 4 — Agentic SOC & Knowledge Graph (Completed)
- relational Cybersecurity Knowledge Graph + NetworkX attack paths (`sentinelx.graph`)
- verified vs unverified threat intel & MITRE ATT&CK catalog (`sentinelx.intel`)
- 8-agent deterministic orchestrator, 7-factor explainable risk scoring, and `EvidenceVerificationAgent` gate (`sentinelx.agents`)

## Phase 5 — SOAR, Digital Twin & Merkle Audit (Completed)
- controlled synthetic Digital Twin what-if simulator (`sentinelx.twin`)
- fail-closed deterministic policy engine & human approval TTL workflow (`sentinelx.policy`)
- idempotent dry-run/lab SOAR adapters & rollback (`sentinelx.soar`)
- SHA-256 hash-chained audit trail + Merkle batch anchoring (`sentinelx.audit.merkle`)

## Phase 6 — Advanced Intelligence & Dashboard (Completed)
- predictive risk forecasts with uncertainty intervals & baseline backtest (`sentinelx.predictive`)
- controlled self-improving rule proposals (`sentinelx.improvement`)
- continuous validation & ATT&CK coverage replay (`sentinelx.validation`)
- NIST CSF 2.0 & NIST AI RMF posture assessment + executive reports (`sentinelx.posture`)
- React + TypeScript operational SOC dashboard (`frontend/`)

## Phase 7 — Research Validation & Deployment (Completed)
- reproducible `RQ1`–`RQ5` ablation benchmark suite (`sentinelx.evaluation.benchmarks`)
- end-to-end integration, security, and regression tests
- Docker + Compose deployment artifacts (`Dockerfile`, `docker-compose.yml`) and CI workflow

## Git Milestones
Use small commits such as `docs: add SRS`, `feat: add canonical event schema`, `feat: add CSV ingestion`, `test: add normalization tests`, and `feat: add rule engine`.
