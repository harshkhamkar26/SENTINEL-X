# ADR-003: Hash-Chained Tamper-Evident Audit Store

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
`FR-13` requires immutable-style audit records, and `docs/THREAT_MODEL.md` identifies audit-log tampering as a primary threat. Using blockchain would introduce unnecessary consensus overhead for a single-organization SOC platform.

## Decision
1. Implement an append-only `audit_logs` table recording `seq`, `audit_id`, `timestamp`, `actor`, `actor_role`, `event_category`, `action`, `resource_type`, `resource_id`, `outcome`, `details_json`, `prev_hash`, `payload_hash`, and `entry_hash`.
2. Compute `payload_hash = SHA256(canonical_json(audit_fields))` and `entry_hash = SHA256(f"{seq}|{prev_hash}|{payload_hash}")`, chained from a deterministic genesis hash (`0` * 64).
3. Expose programmatic and HTTP verification (`verify_chain()`) that re-computes every link in sequence order and reports the exact first corrupted sequence number if tampered.
4. Prevent `UPDATE` / `DELETE` operations via application-layer immutability and database triggers on SQLite/PostgreSQL.

## Consequences
- Any post-hoc modification or deletion of an audit row breaks the hash chain deterministically and is detectable in O(N) verification time.
