import { GraphSummary } from "../api";

export function AttackGraphCanvas({ graph }: { graph: GraphSummary | null }) {
  if (!graph || graph.nodes.length === 0) {
    return (
      <p className="muted">
        Select a case and run investigation to render its Knowledge Graph.
      </p>
    );
  }
  const width = 680;
  const height = 340;
  const cx = width / 2;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.36;

  const positions = new Map<string, { x: number; y: number }>();
  graph.nodes.forEach((node, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(graph.nodes.length, 1);
    positions.set(node.node_id, {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    });
  });

  return (
    <div>
      <svg
        width="100%"
        viewBox={`0 0 ${width} ${height}`}
        style={{ background: "#090e17", borderRadius: 8 }}
      >
        {graph.edges.map((edge) => {
          const s = positions.get(edge.src_node_id);
          const t = positions.get(edge.dst_node_id);
          if (!s || !t) return null;
          return (
            <line
              key={edge.edge_id}
              x1={s.x}
              y1={s.y}
              x2={t.x}
              y2={t.y}
              stroke="#334155"
              strokeWidth={1.3}
            />
          );
        })}
        {graph.nodes.map((node) => {
          const p = positions.get(node.node_id)!;
          const color =
            node.entity_type === "case"
              ? "#ef4444"
              : node.entity_type === "alert"
                ? "#f59e0b"
                : node.entity_type === "technique"
                  ? "#a855f7"
                  : "#38bdf8";
          return (
            <g key={node.node_id}>
              <circle cx={p.x} cy={p.y} r={10} fill={color} />
              <text x={p.x + 12} y={p.y + 4} fill="#cbd5e1" fontSize="10">
                {node.entity_type}:{node.entity_key.slice(0, 18)}
              </text>
            </g>
          );
        })}
      </svg>
      <p className="muted">
        Nodes: {graph.node_count} | Edges: {graph.edge_count} | Shared entities:{" "}
        {graph.shared_suspicious_entities.join(", ") || "none"}
      </p>
    </div>
  );
}
