import { FormEvent, useEffect, useState } from "react";
import { DashboardSnapshot, login, sentinelApi } from "./api";
import { BlockchainTab } from "./components/BlockchainTab";
import { CommandCenterTab, NavTabId } from "./components/CommandCenterTab";
import { IncidentsAgentsTab } from "./components/IncidentsAgentsTab";
import { KnowledgeGraphExplorer } from "./components/KnowledgeGraphExplorer";
import { PredictivePostureTab } from "./components/PredictivePostureTab";
import { TelemetryMLTab } from "./components/TelemetryMLTab";
import { TwinSoarTab } from "./components/TwinSoarTab";

const NAV_ITEMS: Array<{ id: NavTabId; label: string }> = [
  { id: "command", label: "Command Center" },
  { id: "graph", label: "Knowledge Graph" },
  { id: "incidents", label: "Incidents & 8-Agents" },
  { id: "telemetry", label: "Telemetry, Rules & ML" },
  { id: "twin", label: "Digital Twin & SOAR" },
  { id: "predictive", label: "Predictive & Posture" },
  { id: "blockchain", label: "Blockchain & Audit" },
];

export default function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("sx_token") || "");
  const [role, setRole] = useState<string>(() => sessionStorage.getItem("sx_role") || "");
  const [username, setUsername] = useState<string>("admin");
  const [password, setPassword] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [activeTab, setActiveTab] = useState<NavTabId>("command");
  const [busy, setBusy] = useState<boolean>(false);

  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string>("");

  async function refreshSnapshot(authToken: string) {
    try {
      setError("");
      const snap = await sentinelApi.getSnapshot(authToken);
      setSnapshot(snap);
      if (snap.cases.length > 0 && !selectedCaseId) {
        setSelectedCaseId(snap.cases[0].case_id);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load SOC snapshot";
      if (msg.startsWith("401:")) {
        sessionStorage.removeItem("sx_token");
        setToken("");
      }
      setError(msg);
    }
  }

  useEffect(() => {
    if (token) {
      refreshSnapshot(token);
    }
  }, [token]);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    try {
      setError("");
      setBusy(true);
      const res = await login(username, password);
      sessionStorage.setItem("sx_token", res.access_token);
      sessionStorage.setItem("sx_role", res.role);
      setToken(res.access_token);
      setRole(res.role);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleSeedDemo() {
    if (!token) return;
    try {
      setBusy(true);
      setError("");
      await sentinelApi.seedFullDemo(token);
      await refreshSnapshot(token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run guided demo");
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "grid",
          placeItems: "center",
          padding: 20,
        }}
      >
        <div className="card" style={{ maxWidth: 460, width: "100%", padding: 28 }}>
          <div className="brand-title" style={{ marginBottom: 6 }}>
            <span className="brand-dot" />
            <span>SENTINEL-X</span>
          </div>
          <p className="muted" style={{ marginTop: 0 }}>
            Self-Adaptive, Evidence-Grounded Multi-Agent Cybersecurity Intelligence &amp;
            Autonomous Defense Platform
          </p>
          <div className="explain-box">
            <strong>RBAC Protected Console:</strong> Sign in to inspect grounded Knowledge Graphs,
            8-agent investigations, Digital Twin blast-radius simulations, and Merkle audit proofs.
          </div>
          {error && <div className="error-banner">{error}</div>}
          <form onSubmit={handleLogin} style={{ display: "grid", gap: 12 }}>
            <input
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Authenticating..." : "Sign In to SOC Console"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const badgeCount = (id: NavTabId): number | undefined => {
    if (!snapshot) return undefined;
    if (id === "incidents") return snapshot.counts.cases;
    if (id === "graph") return snapshot.full_graph.node_count;
    if (id === "twin")
      return snapshot.approvals.filter((a) => a.approval_status === "pending").length;
    if (id === "blockchain") return snapshot.anchors.length;
    return undefined;
  };

  return (
    <div className="layout-root">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="brand-box">
          <div className="brand-title">
            <span className="brand-dot" />
            <span>SENTINEL-X</span>
          </div>
          <div className="brand-sub">
            Autonomous SOC &amp; Evidence-Grounded Cyber Defense
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => {
            const count = badgeCount(item.id);
            return (
              <button
                key={item.id}
                className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
                onClick={() => setActiveTab(item.id)}
              >
                <span>{item.label}</span>
                {count !== undefined && <span className="nav-pill">{count}</span>}
              </button>
            );
          })}
        </nav>

        <div style={{ marginTop: "auto", paddingTop: 14, borderTop: "1px solid var(--border)" }}>
          <div className="muted">
            Signed in as <strong>{snapshot?.user.username ?? username}</strong>
          </div>
          <div className="badge badge-info" style={{ marginTop: 6 }}>
            Role: {role || snapshot?.user.role}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-area">
        <header className="topbar">
          <div>
            <strong>{NAV_ITEMS.find((i) => i.id === activeTab)?.label}</strong>
            <div className="muted" style={{ fontSize: "0.78rem" }}>
              AI assists reasoning — deterministic policy &amp; evidence verification govern action.
            </div>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="primary" disabled={busy} onClick={handleSeedDemo}>
              {busy ? "Running…" : "Seed Demo & Detect"}
            </button>
            <button onClick={() => refreshSnapshot(token)}>Refresh</button>
            <button
              onClick={() => {
                sessionStorage.removeItem("sx_token");
                sessionStorage.removeItem("sx_role");
                setToken("");
                setSnapshot(null);
              }}
            >
              Sign Out
            </button>
          </div>
        </header>

        <main className="content-wrap">
          {error && <div className="error-banner">{error}</div>}

          {/* Top KPI Strip */}
          <section className="kpi-grid">
            <div className="card">
              <div className="kpi-label">NIST CSF 2.0</div>
              <div className="kpi-value">
                {snapshot?.posture.overall_csf_score ?? "--"}
                <span className="muted"> /100</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">NIST AI RMF</div>
              <div className="kpi-value">
                {snapshot?.posture.overall_ai_rmf_score ?? "--"}
                <span className="muted"> /100</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Events / Cases</div>
              <div className="kpi-value">
                {snapshot?.counts.events ?? 0}{" "}
                <span className="muted">/ {snapshot?.counts.cases ?? 0} cases</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Knowledge Graph</div>
              <div className="kpi-value">
                {snapshot?.full_graph.node_count ?? 0}{" "}
                <span className="muted">nodes / {snapshot?.full_graph.edge_count ?? 0} edges</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Audit Hash Chain</div>
              <div className="kpi-value" style={{ fontSize: "1.1rem", marginTop: 10 }}>
                <span
                  className={`badge ${
                    snapshot?.audit_verify.valid ? "badge-ok" : "badge-danger"
                  }`}
                >
                  {snapshot?.audit_verify.valid
                    ? `VALID (${snapshot.audit_verify.checked_records})`
                    : "COMPROMISED"}
                </span>
              </div>
            </div>
          </section>

          {activeTab === "command" && (
            <CommandCenterTab
              snapshot={snapshot}
              onNavigate={setActiveTab}
              onSeedDemo={handleSeedDemo}
              busy={busy}
            />
          )}

          {activeTab === "graph" && (
            <KnowledgeGraphExplorer
              token={token}
              cases={snapshot?.cases ?? []}
              selectedCaseId={selectedCaseId}
              fullGraph={snapshot?.full_graph ?? null}
              riskyAssets={snapshot?.risky_assets ?? []}
              onSelectCase={setSelectedCaseId}
              onError={setError}
            />
          )}

          {activeTab === "incidents" && (
            <IncidentsAgentsTab
              token={token}
              cases={snapshot?.cases ?? []}
              alerts={snapshot?.alerts ?? []}
              selectedCaseId={selectedCaseId}
              onSelectCase={setSelectedCaseId}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
            />
          )}

          {activeTab === "telemetry" && (
            <TelemetryMLTab
              token={token}
              rules={snapshot?.rules ?? []}
              mlModels={snapshot?.ml_models ?? []}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
            />
          )}

          {activeTab === "twin" && (
            <TwinSoarTab
              token={token}
              cases={snapshot?.cases ?? []}
              selectedCaseId={selectedCaseId}
              approvals={snapshot?.approvals ?? []}
              soarActions={snapshot?.soar_actions ?? []}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
            />
          )}

          {activeTab === "predictive" && (
            <PredictivePostureTab
              token={token}
              predictive={snapshot?.predictive ?? null}
              posture={snapshot?.posture ?? null}
              onError={setError}
            />
          )}

          {activeTab === "blockchain" && (
            <BlockchainTab
              token={token}
              anchors={snapshot?.anchors ?? []}
              recentAudit={snapshot?.recent_audit ?? []}
              auditValid={snapshot?.audit_verify ?? null}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
            />
          )}
        </main>
      </div>
    </div>
  );
}
