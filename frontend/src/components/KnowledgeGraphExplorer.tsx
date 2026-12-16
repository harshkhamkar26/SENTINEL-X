import { useEffect, useMemo, useRef, useState } from "react";
import {
  CaseItem,
  EvidenceEventDetail,
  GraphEdgeItem,
  GraphNodeItem,
  GraphPathItem,
  GraphSummary,
  RiskyAssetItem,
  sentinelApi,
} from "../api";

interface KnowledgeGraphExplorerProps {
  token: string;
  cases: CaseItem[];
  selectedCaseId: string;
  fullGraph: GraphSummary | null;
  riskyAssets: RiskyAssetItem[];
  onSelectCase: (id: string) => void;
  onError: (msg: string) => void;
}

interface SimNode extends GraphNodeItem {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

const ENTITY_META: Record<
  string,
  { color: string; short: string; plainLabel: string; radius: number }
> = {
  case: { color: "#fb7185", short: "INC", plainLabel: "Security Incident Case", radius: 22 },
  alert: { color: "#f97316", short: "ALT", plainLabel: "Correlated Security Alert", radius: 18 },
  technique: { color: "#c084fc", short: "MITRE", plainLabel: "MITRE ATT&CK Technique", radius: 17 },
  ip: { color: "#38bdf8", short: "IP", plainLabel: "Network IP Address", radius: 16 },
  host: { color: "#34d399", short: "HOST", plainLabel: "Monitored Server / Endpoint", radius: 18 },
  user: { color: "#fbbf24", short: "USER", plainLabel: "User / Service Account", radius: 16 },
  process: { color: "#f472b6", short: "PROC", plainLabel: "Executed Process", radius: 15 },
  domain: { color: "#818cf8", short: "DOM", plainLabel: "External Domain", radius: 16 },
  event: { color: "#64748b", short: "EVT", plainLabel: "Grounded Telemetry Event", radius: 12 },
};

const RELATION_PLAIN: Record<string, string> = {
  CONNECTED_TO: "communicated over network with",
  AUTHENTICATED_AS: "attempted or succeeded login as",
  EXECUTED_ON: "ran process on",
  ASSOCIATED_WITH: "observed in telemetry event",
  GENERATED_ALERT: "triggered detection alert",
  PART_OF_INCIDENT: "grouped into incident case",
  INDICATES_TECHNIQUE: "mapped to MITRE ATT&CK technique",
};

export function KnowledgeGraphExplorer({
  token,
  cases,
  selectedCaseId,
  fullGraph,
  riskyAssets,
  onSelectCase,
  onError,
}: KnowledgeGraphExplorerProps) {
  const [scope, setScope] = useState<"full" | "case">(fullGraph?.node_count ? "full" : "case");
  const [graph, setGraph] = useState<GraphSummary | null>(fullGraph);
  const [showEvents, setShowEvents] = useState<boolean>(true);
  const [physicsActive, setPhysicsActive] = useState<boolean>(true);
  const [searchTerm, setSearchTerm] = useState<string>("");
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());

  const [selectedNode, setSelectedNode] = useState<GraphNodeItem | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeItem | null>(null);

  const [pathSource, setPathSource] = useState<string>("");
  const [pathTarget, setPathTarget] = useState<string>("");
  const [paths, setPaths] = useState<GraphPathItem[]>([]);

  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const dragNodeRef = useRef<string | null>(null);
  const panStartRef = useRef<{ x: number; y: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [simNodes, setSimNodes] = useState<SimNode[]>([]);
  const simNodesRef = useRef<SimNode[]>([]);

  // Load graph based on scope
  useEffect(() => {
    if (!token) return;
    if (scope === "full") {
      if (fullGraph) {
        setGraph(fullGraph);
      } else {
        sentinelApi
          .getFullGraph(token)
          .then(setGraph)
          .catch((e) => onError(String(e)));
      }
      return;
    }
    if (scope === "case" && selectedCaseId) {
      sentinelApi
        .getCaseGraph(token, selectedCaseId)
        .then(setGraph)
        .catch((e) => onError(String(e)));
    }
  }, [token, scope, selectedCaseId, fullGraph]);

  // Filter nodes & edges
  const visibleData = useMemo(() => {
    if (!graph) return { nodes: [] as GraphNodeItem[], edges: [] as GraphEdgeItem[] };
    const q = searchTerm.trim().toLowerCase();
    const nodes = graph.nodes.filter((n) => {
      if (!showEvents && n.entity_type === "event") return false;
      if (hiddenTypes.has(n.entity_type)) return false;
      if (q && !n.entity_key.toLowerCase().includes(q) && !n.entity_type.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
    const visibleIds = new Set(nodes.map((n) => n.node_id));
    const edges = graph.edges.filter(
      (e) => visibleIds.has(e.src_node_id) && visibleIds.has(e.dst_node_id)
    );
    return { nodes, edges };
  }, [graph, showEvents, hiddenTypes, searchTerm]);

  // Initialize node positions in semantic radial clusters
  useEffect(() => {
    const W = 900;
    const H = 520;
    const prevMap = new Map(simNodesRef.current.map((n) => [n.node_id, n]));
    const count = Math.max(visibleData.nodes.length, 1);

    const initialized: SimNode[] = visibleData.nodes.map((n, idx) => {
      const existing = prevMap.get(n.node_id);
      if (existing) {
        return { ...n, x: existing.x, y: existing.y, vx: existing.vx, vy: existing.vy };
      }
      const angle = (2 * Math.PI * idx) / count;
      const ring = n.entity_type === "case" ? 50 : n.entity_type === "alert" ? 130 : 210;
      return {
        ...n,
        x: W / 2 + ring * Math.cos(angle) + ((idx % 5) - 2) * 14,
        y: H / 2 + ring * Math.sin(angle) + ((idx % 3) - 1) * 14,
        vx: 0,
        vy: 0,
      };
    });

    simNodesRef.current = initialized;
    setSimNodes(initialized);

    // Populate default path endpoints from entity keys if unset
    const entityKeys = visibleData.nodes
      .filter((n) => ["ip", "host", "user", "domain"].includes(n.entity_type))
      .map((n) => n.entity_key);
    if (entityKeys.length >= 2 && (!pathSource || !pathTarget)) {
      setPathSource(entityKeys[0]);
      setPathTarget(entityKeys[entityKeys.length - 1]);
    }
  }, [visibleData.nodes]);

  // Lightweight 60fps spring-force layout loop
  useEffect(() => {
    if (!physicsActive || visibleData.nodes.length === 0) return;
    const W = 900;
    const H = 520;
    let rafId = 0;
    let ticks = 0;

    const step = () => {
      const nodes = simNodesRef.current;
      const nCount = nodes.length;
      if (nCount === 0) return;

      const idxMap = new Map(nodes.map((n, i) => [n.node_id, i]));

      // Repulsion between nodes
      for (let i = 0; i < nCount; i++) {
        const a = nodes[i];
        if (dragNodeRef.current === a.node_id) continue;
        // Center gravity
        a.vx += (W / 2 - a.x) * 0.004;
        a.vy += (H / 2 - a.y) * 0.004;

        for (let j = i + 1; j < nCount; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const distSq = dx * dx + dy * dy + 25;
          const force = 1600 / distSq;
          const dist = Math.sqrt(distSq);
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          if (dragNodeRef.current !== a.node_id) {
            a.vx += fx;
            a.vy += fy;
          }
          if (dragNodeRef.current !== b.node_id) {
            b.vx -= fx;
            b.vy -= fy;
          }
        }
      }

      // Spring attraction along edges
      for (const edge of visibleData.edges) {
        const si = idxMap.get(edge.src_node_id);
        const ti = idxMap.get(edge.dst_node_id);
        if (si === undefined || ti === undefined) continue;
        const s = nodes[si];
        const t = nodes[ti];
        const dx = t.x - s.x;
        const dy = t.y - s.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const targetDist = 115;
        const spring = (dist - targetDist) * 0.025;
        const fx = (dx / dist) * spring;
        const fy = (dy / dist) * spring;
        if (dragNodeRef.current !== s.node_id) {
          s.vx += fx;
          s.vy += fy;
        }
        if (dragNodeRef.current !== t.node_id) {
          t.vx -= fx;
          t.vy -= fy;
        }
      }

      for (const n of nodes) {
        if (dragNodeRef.current === n.node_id) continue;
        n.vx *= 0.82;
        n.vy *= 0.82;
        n.x = Math.max(36, Math.min(W - 36, n.x + n.vx));
        n.y = Math.max(36, Math.min(H - 36, n.y + n.vy));
      }

      ticks += 1;
      setSimNodes([...nodes]);
      if (ticks < 220) {
        rafId = requestAnimationFrame(step);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [physicsActive, visibleData.edges, visibleData.nodes.length]);

  const highlightedNodes = useMemo(() => {
    const set = new Set<string>();
    for (const p of paths) {
      for (const nk of p.node_keys) {
        set.add(nk);
      }
    }
    return set;
  }, [paths]);

  const nodeById = useMemo(() => new Map(simNodes.map((n) => [n.node_id, n])), [simNodes]);

  // Grounded evidence connected to selected node or edge
  const selectedEvidence = useMemo(() => {
    if (!graph) return [] as EvidenceEventDetail[];
    const evMap = graph.evidence_events || {};
    if (selectedEdge) {
      return selectedEdge.evidence_event_id && evMap[selectedEdge.evidence_event_id]
        ? [evMap[selectedEdge.evidence_event_id]]
        : [];
    }
    if (!selectedNode) return [];
    if (selectedNode.entity_type === "event" && evMap[selectedNode.entity_key]) {
      return [evMap[selectedNode.entity_key]];
    }
    const ids = new Set<string>();
    for (const edge of graph.edges) {
      if (edge.src_node_id === selectedNode.node_id || edge.dst_node_id === selectedNode.node_id) {
        if (edge.evidence_event_id) ids.add(edge.evidence_event_id);
        const otherId =
          edge.src_node_id === selectedNode.node_id ? edge.dst_node_id : edge.src_node_id;
        const other = graph.nodes.find((n) => n.node_id === otherId);
        if (other?.entity_type === "event") ids.add(other.entity_key);
      }
    }
    return Array.from(ids)
      .map((id) => evMap[id])
      .filter((x): x is EvidenceEventDetail => Boolean(x));
  }, [graph, selectedNode, selectedEdge]);

  const selectableEntityKeys = useMemo(() => {
    if (!graph) return [] as string[];
    return Array.from(
      new Set(
        graph.nodes
          .filter((n) => ["ip", "host", "user", "domain", "process"].includes(n.entity_type))
          .map((n) => n.entity_key)
      )
    );
  }, [graph]);

  function handleSvgPointerMove(e: React.PointerEvent<SVGSVGElement>) {
    if (!svgRef.current) return;
    if (dragNodeRef.current) {
      const rect = svgRef.current.getBoundingClientRect();
      const sx = ((e.clientX - rect.left) / rect.width) * 900;
      const sy = ((e.clientY - rect.top) / rect.height) * 520;
      const worldX = (sx - 450 - pan.x) / zoom + 450;
      const worldY = (sy - 260 - pan.y) / zoom + 260;
      const target = simNodesRef.current.find((n) => n.node_id === dragNodeRef.current);
      if (target) {
        target.x = worldX;
        target.y = worldY;
        target.vx = 0;
        target.vy = 0;
        setSimNodes([...simNodesRef.current]);
      }
    } else if (panStartRef.current) {
      const dx = e.clientX - panStartRef.current.x;
      const dy = e.clientY - panStartRef.current.y;
      panStartRef.current = { x: e.clientX, y: e.clientY };
      setPan((prev) => ({ x: prev.x + dx, y: prev.y + dy }));
    }
  }

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <div className="explain-box">
        <strong>Why Grounded Knowledge Graphs Matter:</strong> Isolated alerts don&apos;t show how
        an attacker moved. This interactive graph connects real <strong>IPs, Users, Hosts,
        Processes, Alerts, Incidents, and MITRE ATT&amp;CK Techniques</strong>—and every edge traces
        back to a verified <span className="mono">event_id</span>. Drag any node, zoom, or trace an
        attack path below.
      </div>

      {/* Controls Bar */}
      <div className="card" style={{ padding: "12px 16px" }}>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 10,
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <select value={scope} onChange={(e) => setScope(e.target.value as "full" | "case")}>
              <option value="full">Full Threat Landscape</option>
              <option value="case">Selected Case Subgraph</option>
            </select>
            {scope === "case" && (
              <select value={selectedCaseId} onChange={(e) => onSelectCase(e.target.value)}>
                {cases.map((c) => (
                  <option key={c.case_id} value={c.case_id}>
                    {c.title}
                  </option>
                ))}
              </select>
            )}
            <input
              placeholder="Search node (IP, user, host, T1110)..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{ width: 220 }}
            />
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "0.84rem" }}>
              <input
                type="checkbox"
                checked={showEvents}
                onChange={(e) => setShowEvents(e.target.checked)}
              />
              Show Raw Event Nodes
            </label>
          </div>

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button className="sm" onClick={() => setPhysicsActive((v) => !v)}>
              {physicsActive ? "Pause Physics" : "Resume Physics"}
            </button>
            <button className="sm" onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.2).toFixed(2)))}>
              Zoom +
            </button>
            <button className="sm" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.2).toFixed(2)))}>
              Zoom -
            </button>
            <button
              className="sm"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
            >
              Reset View
            </button>
          </div>
        </div>

        {/* Entity Type Filter Legend */}
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10 }}>
          {Object.entries(ENTITY_META).map(([etype, meta]) => {
            const hidden = hiddenTypes.has(etype);
            return (
              <button
                key={etype}
                className="sm"
                style={{
                  opacity: hidden ? 0.4 : 1,
                  borderColor: hidden ? "var(--border)" : meta.color,
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
                onClick={() => {
                  setHiddenTypes((prev) => {
                    const next = new Set(prev);
                    if (next.has(etype)) next.delete(etype);
                    else next.add(etype);
                    return next;
                  });
                }}
              >
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: "50%",
                    background: meta.color,
                    display: "inline-block",
                  }}
                />
                {meta.short}
              </button>
            );
          })}
        </div>

        {/* Attack Path Tracer */}
        <div
          style={{
            display: "flex",
            gap: 8,
            flexWrap: "wrap",
            alignItems: "center",
            marginTop: 10,
            paddingTop: 10,
            borderTop: "1px solid var(--border)",
          }}
        >
          <span className="muted">
            <strong>Attack Path Tracer:</strong>
          </span>
          <select value={pathSource} onChange={(e) => setPathSource(e.target.value)}>
            {selectableEntityKeys.map((k) => (
              <option key={`src-${k}`} value={k}>
                From: {k}
              </option>
            ))}
          </select>
          <select value={pathTarget} onChange={(e) => setPathTarget(e.target.value)}>
            {selectableEntityKeys.map((k) => (
              <option key={`dst-${k}`} value={k}>
                To: {k}
              </option>
            ))}
          </select>
          <button
            className="sm primary"
            disabled={!pathSource || !pathTarget}
            onClick={async () => {
              try {
                onError("");
                const res = await sentinelApi.findGraphPaths(token, pathSource, pathTarget);
                setPaths(res);
              } catch (err) {
                onError(err instanceof Error ? err.message : "Path query failed");
              }
            }}
          >
            Trace Shortest Attack Path
          </button>
          {paths.length > 0 && (
            <button className="sm" onClick={() => setPaths([])}>
              Clear Path ({paths[0].hops} hops)
            </button>
          )}
        </div>
      </div>

      {/* Main Graph Canvas + Grounded Evidence Inspector */}
      <div className="kg-split">
        <div className="card" style={{ padding: 0, overflow: "hidden", position: "relative" }}>
          <svg
            ref={svgRef}
            viewBox="0 0 900 520"
            style={{
              width: "100%",
              height: 520,
              background:
                "radial-gradient(circle at center, rgba(16, 28, 52, 0.95) 0%, #050912 100%)",
              cursor: dragNodeRef.current ? "grabbing" : "grab",
              display: "block",
            }}
            onWheel={(e) => {
              e.preventDefault();
              const delta = e.deltaY < 0 ? 0.1 : -0.1;
              setZoom((z) => Math.max(0.45, Math.min(2.6, +(z + delta).toFixed(2))));
            }}
            onPointerDown={(e) => {
              if ((e.target as Element).tagName === "svg") {
                panStartRef.current = { x: e.clientX, y: e.clientY };
              }
            }}
            onPointerMove={handleSvgPointerMove}
            onPointerUp={() => {
              dragNodeRef.current = null;
              panStartRef.current = null;
            }}
            onPointerLeave={() => {
              dragNodeRef.current = null;
              panStartRef.current = null;
            }}
          >
            <defs>
              <marker
                id="arrow-default"
                viewBox="0 0 10 10"
                refX="20"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
              </marker>
              <marker
                id="arrow-path"
                viewBox="0 0 10 10"
                refX="20"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24" />
              </marker>
            </defs>

            <g transform={`translate(${450 + pan.x}, ${260 + pan.y}) scale(${zoom}) translate(-450, -260)`}>
              {/* Edges */}
              {visibleData.edges.map((edge) => {
                const s = nodeById.get(edge.src_node_id);
                const t = nodeById.get(edge.dst_node_id);
                if (!s || !t) return null;

                const sTag = `${s.entity_type}:${s.entity_key}`;
                const tTag = `${t.entity_type}:${t.entity_key}`;
                const onAttackPath = highlightedNodes.has(sTag) && highlightedNodes.has(tTag);
                const isSelected = selectedEdge?.edge_id === edge.edge_id;

                const mx = (s.x + t.x) / 2;
                const my = (s.y + t.y) / 2;

                return (
                  <g
                    key={edge.edge_id}
                    style={{ cursor: "pointer" }}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSelectedNode(null);
                      setSelectedEdge(edge);
                    }}
                  >
                    <line
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={isSelected ? "#38bdf8" : onAttackPath ? "#fbbf24" : "#334155"}
                      strokeWidth={isSelected ? 3 : onAttackPath ? 2.6 : 1.4}
                      strokeOpacity={paths.length > 0 && !onAttackPath ? 0.28 : 0.88}
                      className={onAttackPath ? "edge-attack-path" : ""}
                      markerEnd={onAttackPath ? "url(#arrow-path)" : "url(#arrow-default)"}
                    />
                    {(isSelected || onAttackPath) && (
                      <text
                        x={mx}
                        y={my - 4}
                        textAnchor="middle"
                        fill={onAttackPath ? "#fde68a" : "#7dd3fc"}
                        fontSize="9"
                        fontWeight="600"
                      >
                        {edge.relation_type}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Nodes */}
              {simNodes.map((node) => {
                const meta = ENTITY_META[node.entity_type] || ENTITY_META.event;
                const tag = `${node.entity_type}:${node.entity_key}`;
                const isSelected = selectedNode?.node_id === node.node_id;
                const onPath = highlightedNodes.has(tag);
                const dimmed = paths.length > 0 && !onPath;
                const isShared = graph?.shared_suspicious_entities.includes(tag);

                return (
                  <g
                    key={node.node_id}
                    transform={`translate(${node.x}, ${node.y})`}
                    style={{ cursor: "pointer", opacity: dimmed ? 0.35 : 1 }}
                    onPointerDown={(e) => {
                      e.stopPropagation();
                      dragNodeRef.current = node.node_id;
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedEdge(null);
                      setSelectedNode(node);
                    }}
                  >
                    {(isSelected || isShared || onPath) && (
                      <circle
                        r={meta.radius + 6}
                        fill="none"
                        stroke={isSelected ? "#ffffff" : onPath ? "#fbbf24" : "#fb7185"}
                        strokeWidth={2}
                        strokeOpacity={0.85}
                      />
                    )}
                    <circle
                      r={meta.radius}
                      fill="#09101e"
                      stroke={meta.color}
                      strokeWidth={2.5}
                    />
                    <text
                      textAnchor="middle"
                      dy="3"
                      fill={meta.color}
                      fontSize="8.5"
                      fontWeight="700"
                    >
                      {meta.short}
                    </text>
                    <text
                      y={meta.radius + 13}
                      textAnchor="middle"
                      fill="#e2e8f0"
                      fontSize="10"
                      fontWeight={isSelected ? "700" : "500"}
                    >
                      {node.entity_key.length > 20
                        ? `${node.entity_key.slice(0, 18)}…`
                        : node.entity_key}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
          <div
            style={{
              padding: "10px 14px",
              borderTop: "1px solid var(--border)",
              display: "flex",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 8,
            }}
          >
            <span className="muted">
              Showing <strong>{visibleData.nodes.length}</strong> nodes &{" "}
              <strong>{visibleData.edges.length}</strong> edges | Shared hubs:{" "}
              {graph?.shared_suspicious_entities.slice(0, 4).join(", ") || "none"}
            </span>
            <span className="muted">Tip: Drag nodes to rearrange, scroll to zoom</span>
          </div>
        </div>

        {/* Grounded Evidence Inspector Panel */}
        <div className="card" style={{ maxHeight: 575, overflowY: "auto" }}>
          <h3>Grounded Evidence Inspector</h3>
          {!selectedNode && !selectedEdge && (
            <>
              <p className="muted">
                Click any <strong>node</strong> or <strong>arrow</strong> in the graph to inspect
                its plain-English role and exact underlying telemetry records.
              </p>
              {paths.length > 0 && (
                <div className="list-item">
                  <strong>Reconstructed Attack Path ({paths[0].hops} hops)</strong>
                  <div className="muted" style={{ marginTop: 6 }}>
                    {paths[0].node_keys.join(" -> ")}
                  </div>
                </div>
              )}
              <h4>Top High-Risk Connected Assets</h4>
              {riskyAssets.slice(0, 5).map((r) => (
                <div key={`${r.entity_type}:${r.entity_key}`} className="list-item">
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <strong>
                      {r.entity_type}:{r.entity_key}
                    </strong>
                    <span className="badge badge-warn">{r.risk_centrality_score}</span>
                  </div>
                  <div className="muted">
                    Connections: {r.degree} | Linked Alerts: {r.alert_connections}
                  </div>
                </div>
              ))}
            </>
          )}

          {selectedNode && (
            <div>
              <span className="badge badge-info" style={{ marginBottom: 8 }}>
                {ENTITY_META[selectedNode.entity_type]?.plainLabel ?? selectedNode.entity_type}
              </span>
              <h4 style={{ margin: "4px 0 8px", wordBreak: "break-all" }}>
                {selectedNode.entity_key}
              </h4>
              {Object.keys(selectedNode.attributes || {}).length > 0 && (
                <div className="list-item mono">
                  {JSON.stringify(selectedNode.attributes, null, 2)}
                </div>
              )}
            </div>
          )}

          {selectedEdge && (
            <div>
              <span className="badge badge-purple" style={{ marginBottom: 8 }}>
                Relationship Link
              </span>
              <h4 style={{ margin: "4px 0 8px" }}>{selectedEdge.relation_type}</h4>
              <p className="muted">
                Meaning: <strong>{RELATION_PLAIN[selectedEdge.relation_type] ?? "linked to"}</strong>{" "}
                (weight {selectedEdge.weight})
              </p>
            </div>
          )}

          {(selectedNode || selectedEdge) && (
            <div style={{ marginTop: 12 }}>
              <h4>Supporting Telemetry Evidence ({selectedEvidence.length})</h4>
              {selectedEvidence.length === 0 ? (
                <p className="muted">No direct raw event records attached to this selection.</p>
              ) : (
                selectedEvidence.map((ev) => (
                  <div key={ev.event_id} className="list-item">
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                      <strong>{ev.event_type}</strong>
                      <span
                        className={`badge ${
                          ev.severity_label === "high" || ev.severity_label === "critical"
                            ? "badge-danger"
                            : "badge-info"
                        }`}
                      >
                        {ev.severity_label}
                      </span>
                    </div>
                    <div className="muted" style={{ marginTop: 4 }}>
                      {ev.src_ip || ev.host || "?"} -&gt; {ev.dst_ip || ev.domain || "local"}
                      {ev.dst_port ? `:${ev.dst_port}` : ""} ({ev.action})
                    </div>
                    {ev.user && <div className="muted">User: {ev.user}</div>}
                    <div className="mono muted" style={{ marginTop: 4 }}>
                      event_id: {ev.event_id}
                    </div>
                    <div className="mono muted">{ev.timestamp}</div>
                    {ev.is_deception && (
                      <span className="badge badge-danger" style={{ marginTop: 4 }}>
                        Canary Deception Hit
                      </span>
                    )}
                    {ev.injection_suspected && (
                      <span className="badge badge-warn" style={{ marginTop: 4 }}>
                        Prompt Injection Quarantined
                      </span>
                    )}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
