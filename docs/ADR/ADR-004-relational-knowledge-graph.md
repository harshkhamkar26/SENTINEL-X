# ADR-004: Relational Cybersecurity Knowledge Graph

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
SENTINEL-X needs to correlate alerts across shared users, IPs, hosts, processes, domains, IOCs, and MITRE ATT&CK techniques and reconstruct multi-hop attack paths. Deploying Neo4j in Phase 1 would complicate local PC setup (`SRS Section 5`).

## Decision
1. Model `entity_nodes` and `entity_edges` in the primary relational database (`SQLite`/`PostgreSQL`) with typed node/edge enums (`CONNECTED_TO`, `AUTHENTICATED_AS`, `EXECUTED_ON`, `ASSOCIATED_WITH`, `GENERATED_ALERT`, `PART_OF_INCIDENT`, `INDICATES_TECHNIQUE`).
2. Use indexed SQL adjacency queries and in-memory `NetworkX` subgraph projections for multi-hop attack-path discovery and centrality/risk calculations in Phase 4.
3. Re-evaluate a dedicated graph engine only if graph size exceeds single-node memory/SQL recursive CTE latency targets.

## Consequences
- Zero extra infrastructure services in Phases 1–4 while keeping graph data transactionally consistent with events, alerts, and cases.
