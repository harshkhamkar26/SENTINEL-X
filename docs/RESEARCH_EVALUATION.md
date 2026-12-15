# Research Evaluation & Hypotheses (`RQ1`–`RQ5`)

## Research Contribution
SENTINEL-X evaluates the controlled integration of evidence-grounded multi-agent investigation, relational Knowledge Graph correlation, synthetic Digital Twin response simulation, calibrated predictive risk scoring, and tamper-evident provenance.

## Research Questions & Ablation Design
1. **RQ1:** Does knowledge-graph-based event correlation improve incident consolidation and path discovery compared with isolated alert analysis?
2. **RQ2:** Does a deterministic `EvidenceVerificationAgent` gate reduce unsupported or fabricated AI conclusions compared with unverified agent output?
3. **RQ3:** Does Digital-Twin what-if simulation reduce operational blast radius compared with severity-only host isolation?
4. **RQ4:** Does analyst feedback analysis safely flag noisy rules and evaluate candidate fixes without auto-deploying untested rules?
5. **RQ5:** Does conditional 8-agent orchestration improve evidence coverage, hypothesis generation, and timeline depth compared with a single-agent triage baseline?

## Reproducing Benchmarks
Run the deterministic evaluation harness (isolated temporary SQLite DB, seeded synthetic multi-scenario suite, zero fabricated numbers):
```bash
python -m sentinelx.evaluation.benchmarks
```
External flow datasets (`CIC-IDS2017`, `UNSW-NB15`, `CTU-13`) follow the grouped time/source split policy documented in `data/README.md` to avoid session leakage.
