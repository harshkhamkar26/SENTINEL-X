# ADR-002: OCSF-Aligned Canonical Event Schema and Untrusted Boundary

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
`docs/ARCHITECTURE.md` defined 17 canonical fields while `docs/UML/CLASS_DIAGRAM.puml` omitted port, host, user, action, process, and OCSF metadata. Furthermore, attacker-controlled log fields pose a prompt-injection and parser-abuse risk.

## Decision
1. Define a unified `CanonicalEvent` schema in `sentinelx.schemas.events` that preserves all 17 existing canonical fields and adds OCSF alignment (`ocsf_version`, `ocsf_class_uid`, `ocsf_category_uid`, `ocsf_activity_id`, `ocsf_severity_id`) plus `process_name`, `domain`, `file_hash`, `asset_id`, `raw_hash`, `dedup_key`, and `is_deception`.
2. Normalize all timestamps to timezone-aware UTC ISO-8601.
3. Compute a deterministic SHA-256 `dedup_key` across normalized source/network/event identity and a 1-second timestamp bucket so replayed/duplicate submissions are idempotent.
4. Quarantine invalid, oversized, or malformed payloads into `quarantined_events` rather than silently dropping them (`NFR: Reliability`).
5. Flag suspicious prompt-injection patterns in string fields (`injection_suspected`) and isolate raw telemetry in an untrusted payload envelope so downstream AI agents never treat event text as instructions.

## Consequences
- Reconciles `ARCHITECTURE.md` and `CLASS_DIAGRAM.puml` without losing backward traceability.
- Enables Phase 2 Zeek/CSV/JSON adapters and Phase 4 Knowledge Graph entity extraction directly from canonical fields.
