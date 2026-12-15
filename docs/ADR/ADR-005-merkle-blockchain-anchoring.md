# ADR-005: Merkle Batch Anchoring & Optional EVM Blockchain Integration

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
Stakeholders asked whether blockchain can be integrated into SENTINEL-X. Storing raw security telemetry or executing per-event consensus on-chain would destroy ingestion throughput, violate data-minimization/privacy controls, and introduce brittle infrastructure for a single-organization SOC.

## Decision
1. Keep the primary operational audit log in SQLite/PostgreSQL with SHA-256 hash chaining (`ADR-003`).
2. Layer a deterministic **Merkle Tree batching & inclusion proof** service (`sentinelx.audit.merkle`) over `audit_logs` sequences `[from_seq..to_seq]`.
3. Provide a pluggable `AnchorBackend` interface supporting:
   - `local_hmac`: zero-infrastructure HMAC-SHA256 signed Merkle batch receipts (default).
   - `file_ledger`: append-only external witness JSONL ledger with sequence continuity.
   - `evm_rpc`: optional EVM JSON-RPC adapter pairing with `contracts/SentinelXAuditAnchor.sol` to anchor only the 32-byte `merkleRoot` + `chainTipHash` on an authorized testnet/enterprise ledger when distributed non-repudiation is required.
4. Provide per-record Merkle inclusion proofs (`GET /api/v1/audit/merkle/proof/{seq}`) so individual records can be cryptographically verified against an anchored root without disclosing unrelated logs.

## Consequences
- Zero performance penalty on event ingestion or agent execution.
- Optional distributed trust / legal non-repudiation when `SENTINELX_ANCHOR_BACKEND=evm_rpc` is configured, while remaining 100% self-contained offline.
