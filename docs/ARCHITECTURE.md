# System Architecture

## Logical Pipeline (Phase 0 Baseline — Preserved)
```text
                 +-----------------------+
                 | Security Data Sources |
                 | PCAP / CSV / Syslog   |
                 | Zeek / IDS / APIs     |
                 +-----------+-----------+
                             |
                             v
                  +----------+----------+
                  | Ingestion Adapters  |
                  +----------+----------+
                             |
                             v
                  +----------+----------+
                  | Normalize + Validate|
                  +----------+----------+
                             |
                 +-----------+------------+
                 |                        |
                 v                        v
          +------+-------+         +------+-------+
          | Rules/IOC    |         | ML Anomaly   |
          | Detection    |         | Risk Scoring |
          +------+-------+         +------+-------+
                 |                        |
                 +-----------+------------+
                             v
                    +--------+--------+
                    | Alert / Case    |
                    +--------+--------+
                             |
                             v
                    +--------+--------+
                    | Agentic SOC     |
                    | Investigation   |
                    +--------+--------+
                             |
                  +----------+----------+
                  | Evidence + Decision|
                  +----------+----------+
                             |
                       Approval/Policy
                             |
                             v
                    +--------+--------+
                    | SOAR Adapters    |
                    | Allow-listed     |
                    | Response Actions |
                    +--------+--------+
                             |
                             v
                       Audit + Metrics
```

## Evolved Autonomous Intelligence Architecture

```text
  Telemetry / Deception Sources (CSV, JSON, Zeek, Synthetic, Canary)
                                |
                                v  [Untrusted Boundary: Size Cap + Rate Limit]
  +------------------------------------------------------------------------+
  | 1. Ingestion & Normalization (OCSF-Aligned + Dedup + Quarantine/DLQ)   |
  +-----------------------------+------------------------------------------+
                                |
         +----------------------+----------------------+
         |                                             |
         v                                             v
  +-----------------------------+       +----------------------------------+
  | 2. Detection, ML & KG       |       | 3. Tamper-Evident Audit Store    |
  |  - Sigma Rules & Correlation|       |  - Append-only SQL + Triggers    |
  |  - ML Risk & SHAP Factors   |------>|  - SHA-256 Hash Chain            |
  |  - Knowledge Graph Entities |       |  - Integrity Verifier API        |
  +--------------+--------------+       +----------------------------------+
                 | (Alerts / Incidents)                ^
                 v                                     |
  +----------------------------------------------------+-------------------+
  | 4. Multi-Agent Investigation Engine (Deterministic Routing + Budgets)  |
  |  Triage -> [TI | Behaviour | Investigation | Risk] -> Response Plan    |
  |                         |                                              |
  |                         v                                              |
  |             [MANDATORY Evidence Verification Gate]                     |
  +-----------------------------+------------------------------------------+
                                | (Verified Findings + Rollback Plan)
                                v
  +------------------------------------------------------------------------+
  | 5. Digital Twin Simulator & Fail-Closed Policy/Approval Engine         |
  |  - What-If Blast Radius Check -> Allow-List -> Human Approval (High)   |
  +-----------------------------+------------------------------------------+
                                | (Approved Scoped Execution)
                                v
  +------------------------------------------------------------------------+
  | 6. Safe SOAR Adapters (Dry-Run/Lab) & Self-Improving Validation Loop   |
  +------------------------------------------------------------------------+
```

## Main Components
1. **Ingestion & Normalization Service (`sentinelx.ingestion`)** — validates untrusted payloads, normalizes timestamps to UTC, maps fields to the OCSF-aligned `CanonicalEvent` schema, deduplicates via `dedup_key`, and quarantines malformed inputs.
2. **Detection Engine (`sentinelx.detection`, Phase 2)** — Sigma-compatible rules, IOC matching, deception weighting, and event correlation.
3. **ML Intelligence Engine (`sentinelx.ml`, Phase 3)** — anomaly/classification models with SHAP attribution and drift monitoring; ML never bypasses deterministic policy controls.
4. **Case & Evidence Manager (`sentinelx.cases`, Phase 2+)** — alerts, incidents, provenance-linked evidence, competing hypotheses, and timeline.
5. **Cybersecurity Knowledge Graph (`sentinelx.graph`, Phase 1 schema / Phase 4 traversal)** — relational `entity_nodes` and `entity_edges` connecting users, IPs, hosts, processes, domains, events, alerts, cases, IOCs, and ATT&CK techniques.
6. **Multi-Agent Orchestrator (`sentinelx.agents`, Phase 4)** — deterministic routing across 8 specialized roles (`Triage`, `Threat Intel`, `Behaviour`, `Investigation`, `Risk`, `Evidence Verification`, `Response Planning`, `Detection Improvement`) with bounded timeouts/retries and mandatory evidence verification.
7. **Digital Twin & Policy/Approval Engine (`sentinelx.twin`, `sentinelx.policy`, Phase 5)** — what-if operational impact simulation, fail-closed allow-list enforcement, and human approval workflow.
8. **SOAR Adapter Layer (`sentinelx.soar`, Phase 5)** — idempotent, reversible, dry-run-capable response interfaces.
9. **Tamper-Evident Audit Store (`sentinelx.audit`, Phase 1)** — append-only SHA-256 hash-chained log covering events, quarantine, auth, investigations, policy decisions, and actions.
10. **Dashboard & API (`sentinelx.api`, `frontend/`, Phase 1 API / Phase 6 UI)** — versioned FastAPI endpoints and operational SOC console.

## Multi-Agent Orchestration Model (Phase 4 Design)
```text
Alert / Case
   |
   v
[Deterministic Router] --(low severity / duplicate)--> [Triage Only] -> Close/Merge
   |
   +--(deception or high/critical or novel anomaly)
   v
[Triage Agent] --> [Parallel: TI Agent + Behaviour Agent]
                          |
                          v
                 [Investigation Agent] (hypotheses + timeline + KG query)
                          |
                          v
                 [Risk Assessment Agent]
                          |
                          v
              [Evidence Verification Agent] <--- rejects ungrounded event/ID claims
                          |
                          v
               [Response Planning Agent] (+ Digital Twin impact check)
```

## Database ER Diagram (Phase 1 Core + Planned Extensions)
```text
users (id, username, role, password_hash, is_active, created_at)
events (event_id, timestamp, source, source_type, ocsf_class_uid, ocsf_severity_id,
        src_ip, dst_ip, src_port, dst_port, protocol, user, host, process_name,
        domain, file_hash, asset_id, action, severity, event_type, raw_reference,
        raw_hash, dedup_key, labels_json, confidence, is_deception, injection_suspected,
        untrusted_payload_json, ingested_at)
quarantined_events (quarantine_id, source, reason, error_details, raw_payload, raw_hash, received_at)
cases (case_id, title, status, priority, severity, risk_score, summary, opened_at, updated_at)
entity_nodes (node_id, entity_type, entity_key, attributes_json, first_seen, last_seen)
entity_edges (edge_id, src_node_id -> entity_nodes, dst_node_id -> entity_nodes,
              relation_type, weight, evidence_event_id, first_seen, last_seen)
audit_logs (seq, audit_id, timestamp, actor, actor_role, event_category, action,
            resource_type, resource_id, outcome, details_json, prev_hash, payload_hash, entry_hash)
```

## Canonical Event Fields (OCSF-Aligned)
Base fields preserved from Phase 0:
`event_id, timestamp, source, source_type, src_ip, dst_ip, src_port, dst_port, protocol, user, host, action, severity, event_type, raw_reference, labels, confidence`

Phase 1 OCSF & governance extensions:
`ocsf_version, ocsf_class_uid, ocsf_category_uid, ocsf_activity_id, ocsf_severity_id, process_name, domain, file_hash, asset_id, raw_hash, dedup_key, is_deception, injection_suspected, untrusted_payload`

## Design Principle
AI assists intelligence and investigation; deterministic security controls govern authorization and execution. Untrusted telemetry never acts as instructions, and high-impact actions fail closed.
