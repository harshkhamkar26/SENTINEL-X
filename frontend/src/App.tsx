import { FormEvent, useEffect, useState } from "react";
import { DashboardSnapshot, login, sentinelApi } from "./api";
import { BlockchainTab } from "./components/BlockchainTab";
import { KnowledgeGraphExplorer } from "./components/KnowledgeGraphExplorer";
import { PredictivePostureTab } from "./components/PredictivePostureTab";
import { TelemetryMLTab } from "./components/TelemetryMLTab";
import { TwinSoarTab } from "./components/TwinSoarTab";
import { UnifiedWorkbenchTab } from "./components/UnifiedWorkbenchTab";
import { NavTabId } from "./components/nav";

const NAV_ITEMS: Array<{ id: NavTabId; label: string }> = [
  { id: "workbench", label: "SOC Workbench" },
  { id: "graph", label: "Live Threat Graph" },
  { id: "detection", label: "Telemetry, Rules & ML" },
  { id: "governance", label: "Posture, Twin & Blockchain" },
];

type GovernanceSubView = "predictive" | "twin" | "blockchain";

export default function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("sx_token") || "");
  const [role, setRole] = useState<string>(() => sessionStorage.getItem("sx_role") || "");
  const [username, setUsername] = useState<string>("admin");
  const [password, setPassword] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [activeTab, setActiveTab] = useState<NavTabId>("workbench");
  const [govView, setGovView] = useState<GovernanceSubView>("predictive");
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
            <strong>RBAC Protected Console:</strong> Sign in to localize incidents across system
            infrastructure, inspect the live Knowledge Graph, review 8-agent grounded conclusions,
            and verify Merkle audit proofs.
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
    if (id === "workbench") return snapshot.counts.cases;
    if (id === "graph") return snapshot.full_graph.node_count;
    if (id === "detection") return snapshot.counts.rules;
    if (id === "governance") return snapshot.anchors.length;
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
            Evidence-Grounded SOC &amp; Live Defense Platform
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
              AI investigates with grounded evidence — deterministic policy &amp; digital twin govern action.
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
              <div className="kpi-label">Active Incidents / Alerts</div>
              <div className="kpi-value">
                {snapshot?.counts.cases ?? 0}{" "}
                <span className="muted">/ {snapshot?.counts.alerts ?? 0} alerts</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Live Knowledge Graph</div>
              <div className="kpi-value">
                {snapshot?.full_graph.node_count ?? 0}{" "}
                <span className="muted">nodes / {snapshot?.full_graph.edge_count ?? 0} edges</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">NIST CSF 2.0 / AI RMF</div>
              <div className="kpi-value">
                {snapshot?.posture.overall_csf_score ?? "--"}{" "}
                <span className="muted">/ {snapshot?.posture.overall_ai_rmf_score ?? "--"}</span>
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Telemetry Events</div>
              <div className="kpi-value">
                {snapshot?.counts.events ?? 0}{" "}
                <span className="muted">({snapshot?.counts.quarantined ?? 0} blocked)</span>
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

          {activeTab === "workbench" && (
            <UnifiedWorkbenchTab
              token={token}
              snapshot={snapshot}
              selectedCaseId={selectedCaseId}
              busy={busy}
              onSelectCase={setSelectedCaseId}
              onNavigate={setActiveTab}
              onSeedDemo={handleSeedDemo}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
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

          {activeTab === "detection" && (
            <TelemetryMLTab
              token={token}
              rules={snapshot?.rules ?? []}
              mlModels={snapshot?.ml_models ?? []}
              onRefresh={() => refreshSnapshot(token)}
              onError={setError}
            />
          )}

          {activeTab === "governance" && (
            <div style={{ display: "grid", gap: 16 }}>
              <div
                className="card"
                style={{ padding: "10px 14px", display: "flex", gap: 8, flexWrap: "wrap" }}
              >
                <button
                  className={govView === "predictive" ? "primary sm" : "sm"}
                  onClick={() => setGovView("predictive")}
                >
                  Predictive Risk, Validation &amp; NIST Posture
                </button>
                <button
                  className={govView === "twin" ? "primary sm" : "sm"}
                  onClick={() => setGovView("twin")}
                >
                  Digital Twin Topology &amp; SOAR Queue
                </button>
                <button
                  className={govView === "blockchain" ? "primary sm" : "sm"}
                  onClick={() => setGovView("blockchain")}
                >
                  Audit Hash Chain &amp; Merkle Blockchain
                </button>
              </div>

              {govView === "predictive" && (
                <PredictivePostureTab
                  token={token}
                  predictive={snapshot?.predictive ?? null}
                  posture={snapshot?.posture ?? null}
                  onError={setError}
                />
              )}

              {govView === "twin" && (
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

              {govView === "blockchain" && (
                <BlockchainTab
                  token={token}
                  anchors={snapshot?.anchors ?? []}
                  recentAudit={snapshot?.recent_audit ?? []}
                  auditValid={snapshot?.audit_verify ?? null}
                  onRefresh={() => refreshSnapshot(token)}
                  onError={setError}
                />
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
