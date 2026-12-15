# ADR-001: Core Backend, Persistence, and Dependency Selection

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
SENTINEL-X requires a reproducible local-first backend capable of running on a developer PC (`Python 3.14`), enforcing strict schema validation, supporting asynchronous APIs, and scaling cleanly from SQLite to PostgreSQL without rewriting business logic.

## Decision
1. Use **FastAPI + Pydantic v2 + pydantic-settings** for strict input validation, OpenAPI generation, and environment-based configuration.
2. Use **SQLAlchemy 2.0** with **SQLite (WAL mode)** for reproducible development and **PostgreSQL** compatibility for multi-user deployment.
3. Use **structlog** for structured JSON logs with automatic secret redaction.
4. Use **Argon2id (`argon2-cffi`) + PyJWT** for RBAC authentication instead of rolling custom auth.
5. Defer heavyweight distributed brokers (Kafka) and graph databases (Neo4j) until single-node throughput or multi-hop graph latency justifies operational overhead.

## Consequences
- Minimal dependency footprint with deterministic unit/integration testing via `pytest` and `httpx`.
- Clean repository/service boundaries allow swapping SQLite for PostgreSQL via `SENTINELX_DATABASE_URL`.
