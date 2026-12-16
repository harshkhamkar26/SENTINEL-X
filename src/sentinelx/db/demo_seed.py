"""Idempotent deterministic demo dataset seeder for serverless/demo cold starts."""

from __future__ import annotations

import threading
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.agents.orchestrator import AgentOrchestrator
from sentinelx.db.models import CaseRecord, EventRecord
from sentinelx.detection.engine import DetectionEngineService
from sentinelx.graph.service import KnowledgeGraphService
from sentinelx.ingestion.normalizer import IngestionService
from sentinelx.intel.service import ThreatIntelService
from sentinelx.ml.pipeline import MLIntelligenceService
from sentinelx.synthetic.generator import SyntheticEventGenerator

_SEED_LOCK = threading.Lock()


def seed_full_demo_flow(
    session: Session,
    *,
    actor: str,
    actor_role: str,
    model_dir: str,
    seed: int = 42,
) -> dict[str, Any]:
    """Run deterministic end-to-end demo seed: telemetry -> rules -> ML -> KG -> 8-agent."""
    suite = SyntheticEventGenerator(seed=seed).generate_mixed_suite()
    ingest = IngestionService(session).ingest_batch(suite, actor=actor, actor_role=actor_role)
    det = DetectionEngineService(session).run_detection(actor=actor, actor_role=actor_role)
    ThreatIntelService(session).ensure_default_indicators()
    session.commit()

    kg = KnowledgeGraphService(session)
    nodes, edges = kg.sync_from_database()

    ml_version = None
    try:
        ml_rep = MLIntelligenceService(session, model_dir=model_dir).train_and_register(
            actor=actor,
            actor_role=actor_role,
        )
        ml_version = ml_rep.version
    except ValueError:
        ml_version = None

    cases = list(session.execute(select(CaseRecord)).scalars().all())
    investigated = 0
    orch = AgentOrchestrator(session)
    for case in cases[:3]:
        investigated += 1
        orch.investigate_case(case.case_id, actor=actor, actor_role=actor_role, force_full=True)

    return {
        "accepted_events": ingest.accepted,
        "detections_created": det.detections_created,
        "cases_created": det.cases_created,
        "graph_nodes": nodes,
        "graph_edges": edges,
        "ml_version": ml_version,
        "cases_investigated": investigated,
    }


def ensure_demo_seeded_if_empty(session: Session, *, model_dir: str) -> None:
    """Thread-safely seed demo data once per ephemeral SQLite instance when enabled."""
    event_count = session.execute(select(func.count()).select_from(EventRecord)).scalar_one()
    if event_count > 0:
        return
    with _SEED_LOCK:
        event_count = session.execute(select(func.count()).select_from(EventRecord)).scalar_one()
        if event_count == 0:
            seed_full_demo_flow(
                session,
                actor="system_autoseed",
                actor_role="system",
                model_dir=model_dir,
                seed=42,
            )
