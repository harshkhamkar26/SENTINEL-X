"""Relational Cybersecurity Knowledge Graph construction and NetworkX path analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import networkx as nx
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.db.models import (
    AlertDetectionLink,
    AlertRecord,
    CaseRecord,
    DetectionRecord,
    EntityEdge,
    EntityNode,
    EventRecord,
)


class GraphNodeOut(BaseModel):
    """Serialized Knowledge Graph node."""

    node_id: str
    entity_type: str
    entity_key: str
    attributes: dict[str, Any]


class GraphEdgeOut(BaseModel):
    """Serialized Knowledge Graph directed relationship edge."""

    edge_id: str
    src_node_id: str
    dst_node_id: str
    relation_type: str
    weight: float
    evidence_event_id: str | None


class GraphPath(BaseModel):
    """Reconstructed attack/relationship path between two entity keys."""

    source: str
    target: str
    hops: int
    node_keys: list[str]
    relations: list[str]


class RiskyAssetRank(BaseModel):
    """Centrality- and alert-weighted risky asset ranking."""

    entity_type: str
    entity_key: str
    degree: int
    alert_connections: int
    risk_centrality_score: float


class GraphSummary(BaseModel):
    """Subgraph projection for a case or whole environment with grounded evidence."""

    node_count: int
    edge_count: int
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    shared_suspicious_entities: list[str]
    evidence_events: dict[str, dict[str, Any]] = {}


class KnowledgeGraphService:
    """Builds and queries the Cybersecurity Knowledge Graph from telemetry and cases."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _upsert_node(
        self,
        entity_type: str,
        entity_key: str,
        attributes: dict[str, Any] | None = None,
        seen_at: datetime | None = None,
    ) -> EntityNode:
        ts = seen_at or datetime.now(UTC)
        node = self._session.execute(
            select(EntityNode).where(
                EntityNode.entity_type == entity_type,
                EntityNode.entity_key == entity_key,
            )
        ).scalar_one_or_none()
        if node is None:
            node = EntityNode(
                entity_type=entity_type,
                entity_key=entity_key,
                attributes=attributes or {},
                first_seen=ts,
                last_seen=ts,
            )
            self._session.add(node)
            self._session.flush()
        else:
            if attributes:
                merged = dict(node.attributes)
                merged.update(attributes)
                node.attributes = merged
            node.last_seen = ts
        return node

    def _upsert_edge(
        self,
        src_node: EntityNode,
        dst_node: EntityNode,
        relation_type: str,
        *,
        evidence_event_id: str | None = None,
        weight: float = 1.0,
        seen_at: datetime | None = None,
    ) -> EntityEdge:
        ts = seen_at or datetime.now(UTC)
        edge = self._session.execute(
            select(EntityEdge).where(
                EntityEdge.src_node_id == src_node.node_id,
                EntityEdge.dst_node_id == dst_node.node_id,
                EntityEdge.relation_type == relation_type,
            )
        ).scalar_one_or_none()
        if edge is None:
            edge = EntityEdge(
                src_node_id=src_node.node_id,
                dst_node_id=dst_node.node_id,
                relation_type=relation_type,
                weight=weight,
                evidence_event_id=evidence_event_id,
                first_seen=ts,
                last_seen=ts,
            )
            self._session.add(edge)
            self._session.flush()
        else:
            edge.weight += weight
            edge.last_seen = ts
            if evidence_event_id and not edge.evidence_event_id:
                edge.evidence_event_id = evidence_event_id
        return edge

    def sync_from_database(self) -> tuple[int, int]:
        """Materialize Knowledge Graph nodes and edges from stored events, detections, and cases."""
        events = list(self._session.execute(select(EventRecord)).scalars().all())
        for ev in events:
            ev_node = self._upsert_node(
                "event",
                ev.event_id,
                {"event_type": ev.event_type, "severity": ev.severity_label},
                seen_at=ev.timestamp,
            )
            src_node = (
                self._upsert_node("ip", ev.src_ip, seen_at=ev.timestamp) if ev.src_ip else None
            )
            dst_node = (
                self._upsert_node("ip", ev.dst_ip, seen_at=ev.timestamp) if ev.dst_ip else None
            )
            host_node = (
                self._upsert_node("host", ev.host, seen_at=ev.timestamp) if ev.host else None
            )
            user_node = (
                self._upsert_node("user", ev.user, seen_at=ev.timestamp) if ev.user else None
            )
            proc_node = (
                self._upsert_node("process", ev.process_name, seen_at=ev.timestamp)
                if ev.process_name
                else None
            )
            domain_node = (
                self._upsert_node("domain", ev.domain, seen_at=ev.timestamp) if ev.domain else None
            )

            if src_node and dst_node:
                self._upsert_edge(
                    src_node,
                    dst_node,
                    "CONNECTED_TO",
                    evidence_event_id=ev.event_id,
                    seen_at=ev.timestamp,
                )
            if src_node and domain_node:
                self._upsert_edge(
                    src_node,
                    domain_node,
                    "CONNECTED_TO",
                    evidence_event_id=ev.event_id,
                    seen_at=ev.timestamp,
                )
            if (src_node or host_node) and user_node:
                actor_origin = src_node or host_node
                assert actor_origin is not None
                self._upsert_edge(
                    actor_origin,
                    user_node,
                    "AUTHENTICATED_AS",
                    evidence_event_id=ev.event_id,
                    seen_at=ev.timestamp,
                )
            if proc_node and host_node:
                self._upsert_edge(
                    proc_node,
                    host_node,
                    "EXECUTED_ON",
                    evidence_event_id=ev.event_id,
                    seen_at=ev.timestamp,
                )
            for entity_node in (src_node, dst_node, host_node, user_node, proc_node, domain_node):
                if entity_node is not None:
                    self._upsert_edge(
                        ev_node,
                        entity_node,
                        "ASSOCIATED_WITH",
                        evidence_event_id=ev.event_id,
                        seen_at=ev.timestamp,
                    )

        alerts = list(self._session.execute(select(AlertRecord)).scalars().all())
        for alert in alerts:
            alert_node = self._upsert_node(
                "alert",
                alert.alert_id,
                {"title": alert.title, "severity": alert.severity_label},
                seen_at=alert.created_at,
            )
            if alert.case_id:
                case_rec = self._session.get(CaseRecord, alert.case_id)
                if case_rec is not None:
                    case_node = self._upsert_node(
                        "case",
                        case_rec.case_id,
                        {"title": case_rec.title, "priority": case_rec.priority},
                        seen_at=case_rec.opened_at,
                    )
                    self._upsert_edge(
                        alert_node,
                        case_node,
                        "PART_OF_INCIDENT",
                        seen_at=alert.created_at,
                    )

            for tech in alert.mitre_techniques:
                tech_node = self._upsert_node("technique", tech, seen_at=alert.created_at)
                self._upsert_edge(
                    alert_node, tech_node, "INDICATES_TECHNIQUE", seen_at=alert.created_at
                )

            det_ids = (
                self._session.execute(
                    select(AlertDetectionLink.detection_id).where(
                        AlertDetectionLink.alert_id == alert.alert_id
                    )
                )
                .scalars()
                .all()
            )
            for det_id in det_ids:
                det = self._session.get(DetectionRecord, det_id)
                if det is None:
                    continue
                ev_node = self._upsert_node("event", det.event_id)
                self._upsert_edge(
                    ev_node,
                    alert_node,
                    "GENERATED_ALERT",
                    evidence_event_id=det.event_id,
                    seen_at=det.created_at,
                )

        self._session.commit()
        node_count = len(self._session.execute(select(EntityNode.node_id)).scalars().all())
        edge_count = len(self._session.execute(select(EntityEdge.edge_id)).scalars().all())
        return node_count, edge_count

    def _build_nx_graph(self) -> tuple[nx.MultiDiGraph, dict[str, EntityNode]]:
        nodes = list(self._session.execute(select(EntityNode)).scalars().all())
        edges = list(self._session.execute(select(EntityEdge)).scalars().all())
        node_map = {n.node_id: n for n in nodes}

        graph = nx.MultiDiGraph()
        for n in nodes:
            graph.add_node(
                n.node_id,
                entity_type=n.entity_type,
                entity_key=n.entity_key,
            )
        for e in edges:
            graph.add_edge(
                e.src_node_id,
                e.dst_node_id,
                relation_type=e.relation_type,
                weight=e.weight,
                evidence_event_id=e.evidence_event_id,
            )
        return graph, node_map

    def find_paths(
        self,
        source_key: str,
        target_key: str,
        *,
        max_hops: int = 5,
    ) -> list[GraphPath]:
        """Reconstruct shortest undirected/relationship paths between two entity keys."""
        graph, node_map = self._build_nx_graph()
        src_ids = [nid for nid, n in node_map.items() if n.entity_key == source_key]
        dst_ids = [nid for nid, n in node_map.items() if n.entity_key == target_key]
        if not src_ids or not dst_ids:
            return []

        undirected = graph.to_undirected()
        paths: list[GraphPath] = []
        for s_id in src_ids:
            for d_id in dst_ids:
                if not nx.has_path(undirected, s_id, d_id):
                    continue
                for raw_path in nx.all_shortest_paths(undirected, s_id, d_id):
                    if len(raw_path) - 1 > max_hops:
                        continue
                    relations: list[str] = []
                    for u, v in zip(raw_path[:-1], raw_path[1:], strict=True):
                        edge_data = graph.get_edge_data(u, v) or graph.get_edge_data(v, u) or {}
                        first_rel = next(iter(edge_data.values())).get("relation_type", "LINKED")
                        relations.append(first_rel)
                    paths.append(
                        GraphPath(
                            source=source_key,
                            target=target_key,
                            hops=len(raw_path) - 1,
                            node_keys=[
                                f"{node_map[nid].entity_type}:{node_map[nid].entity_key}"
                                for nid in raw_path
                            ],
                            relations=relations,
                        )
                    )
        return paths[:5]

    def get_case_subgraph(self, case_id: str) -> GraphSummary:
        """Extract 2-hop neighborhood around a case and identify shared suspicious entities."""
        nodes = list(self._session.execute(select(EntityNode)).scalars().all())
        edges = list(self._session.execute(select(EntityEdge)).scalars().all())
        node_map = {n.node_id: n for n in nodes}

        case_node = next(
            (n for n in nodes if n.entity_type == "case" and n.entity_key == case_id),
            None,
        )
        if case_node is None:
            return GraphSummary(
                node_count=0,
                edge_count=0,
                nodes=[],
                edges=[],
                shared_suspicious_entities=[],
            )

        selected_ids = {case_node.node_id}
        for _ in range(3):
            frontier = set(selected_ids)
            for edge in edges:
                if edge.src_node_id in selected_ids or edge.dst_node_id in selected_ids:
                    frontier.add(edge.src_node_id)
                    frontier.add(edge.dst_node_id)
            selected_ids = frontier

        sub_edges = [
            e for e in edges if e.src_node_id in selected_ids and e.dst_node_id in selected_ids
        ]
        sub_nodes = [node_map[nid] for nid in selected_ids if nid in node_map]

        # Entities linked to >= 2 distinct events inside the subgraph
        event_links: dict[str, set[str]] = {}
        for e in sub_edges:
            if e.relation_type == "ASSOCIATED_WITH" and e.dst_node_id in node_map:
                target = node_map[e.dst_node_id]
                key = f"{target.entity_type}:{target.entity_key}"
                event_links.setdefault(key, set()).add(e.src_node_id)
        shared = sorted(k for k, ev_set in event_links.items() if len(ev_set) >= 2)
        evidence_events = self._load_evidence_details(sub_nodes, sub_edges)

        return GraphSummary(
            node_count=len(sub_nodes),
            edge_count=len(sub_edges),
            nodes=[
                GraphNodeOut(
                    node_id=n.node_id,
                    entity_type=n.entity_type,
                    entity_key=n.entity_key,
                    attributes=n.attributes,
                )
                for n in sub_nodes
            ],
            edges=[
                GraphEdgeOut(
                    edge_id=e.edge_id,
                    src_node_id=e.src_node_id,
                    dst_node_id=e.dst_node_id,
                    relation_type=e.relation_type,
                    weight=e.weight,
                    evidence_event_id=e.evidence_event_id,
                )
                for e in sub_edges
            ],
            shared_suspicious_entities=shared,
            evidence_events=evidence_events,
        )

    def get_full_graph(self, *, max_nodes: int = 120) -> GraphSummary:
        """Return full environment Knowledge Graph with grounded evidence details."""
        nodes = list(self._session.execute(select(EntityNode)).scalars().all())[:max_nodes]
        node_ids = {n.node_id for n in nodes}
        node_map = {n.node_id: n for n in nodes}
        edges = [
            e
            for e in self._session.execute(select(EntityEdge)).scalars().all()
            if e.src_node_id in node_ids and e.dst_node_id in node_ids
        ]

        event_links: dict[str, set[str]] = {}
        for e in edges:
            if e.relation_type == "ASSOCIATED_WITH" and e.dst_node_id in node_map:
                target = node_map[e.dst_node_id]
                key = f"{target.entity_type}:{target.entity_key}"
                event_links.setdefault(key, set()).add(e.src_node_id)
        shared = sorted(k for k, ev_set in event_links.items() if len(ev_set) >= 2)
        evidence_events = self._load_evidence_details(nodes, edges)

        return GraphSummary(
            node_count=len(nodes),
            edge_count=len(edges),
            nodes=[
                GraphNodeOut(
                    node_id=n.node_id,
                    entity_type=n.entity_type,
                    entity_key=n.entity_key,
                    attributes=n.attributes,
                )
                for n in nodes
            ],
            edges=[
                GraphEdgeOut(
                    edge_id=e.edge_id,
                    src_node_id=e.src_node_id,
                    dst_node_id=e.dst_node_id,
                    relation_type=e.relation_type,
                    weight=e.weight,
                    evidence_event_id=e.evidence_event_id,
                )
                for e in edges
            ],
            shared_suspicious_entities=shared,
            evidence_events=evidence_events,
        )

    def _load_evidence_details(
        self,
        nodes: list[EntityNode],
        edges: list[EntityEdge],
    ) -> dict[str, dict[str, Any]]:
        ev_ids = {n.entity_key for n in nodes if n.entity_type == "event"} | {
            e.evidence_event_id for e in edges if e.evidence_event_id
        }
        if not ev_ids:
            return {}
        rows = (
            self._session.execute(select(EventRecord).where(EventRecord.event_id.in_(ev_ids)))
            .scalars()
            .all()
        )
        return {
            ev.event_id: {
                "event_id": ev.event_id,
                "timestamp": ev.timestamp.isoformat(),
                "source": ev.source,
                "source_type": ev.source_type,
                "event_type": ev.event_type,
                "severity_label": ev.severity_label,
                "src_ip": ev.src_ip,
                "dst_ip": ev.dst_ip,
                "dst_port": ev.dst_port,
                "user": ev.user,
                "host": ev.host,
                "process_name": ev.process_name,
                "domain": ev.domain,
                "action": ev.action,
                "is_deception": ev.is_deception,
                "injection_suspected": ev.injection_suspected,
                "raw_reference": ev.raw_reference,
            }
            for ev in rows
        }

    def rank_risky_assets(self, *, top_n: int = 10) -> list[RiskyAssetRank]:
        """Rank hosts, IPs, and users by graph degree and connected alert activity."""
        graph, node_map = self._build_nx_graph()
        undirected = graph.to_undirected()
        rankings: list[RiskyAssetRank] = []

        for nid, node in node_map.items():
            if node.entity_type not in {"host", "ip", "user", "domain", "process"}:
                continue
            deg = undirected.degree(nid)
            alert_hits = 0
            for neighbor in undirected.neighbors(nid):
                nb_node = node_map.get(neighbor)
                if nb_node and nb_node.entity_type == "event":
                    for nb2 in undirected.neighbors(neighbor):
                        if node_map[nb2].entity_type == "alert":
                            alert_hits += 1
            score = round(deg * 1.5 + alert_hits * 4.0, 2)
            rankings.append(
                RiskyAssetRank(
                    entity_type=node.entity_type,
                    entity_key=node.entity_key,
                    degree=deg,
                    alert_connections=alert_hits,
                    risk_centrality_score=score,
                )
            )

        rankings.sort(key=lambda item: item.risk_centrality_score, reverse=True)
        return rankings[:top_n]
