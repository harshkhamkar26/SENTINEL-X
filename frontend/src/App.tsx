import { Component, ErrorInfo, FormEvent, ReactNode, useEffect, useRef, useState } from "react";
import { DashboardSnapshot, login, sentinelApi } from "./api";
import { BlockchainTab } from "./components/BlockchainTab";
import { DottedTerrainCanvas } from "./components/DottedTerrainCanvas";
import { KnowledgeGraphExplorer } from "./components/KnowledgeGraphExplorer";
import { PredictivePostureTab } from "./components/PredictivePostureTab";
import { ReferenceHeroConsole } from "./components/ReferenceHeroConsole";
import { TelemetryMLTab } from "./components/TelemetryMLTab";
import { TwinSoarTab } from "./components/TwinSoarTab";
import { UnifiedWorkbenchTab } from "./components/UnifiedWorkbenchTab";
import { NavTabId } from "./components/nav";

const NAV_ITEMS: Array<{ id: NavTabId; label: string }> = [
  { id: "workbench", label: "Guided Sequence" },
  { id: "graph", label: "Live Threat Graph" },
  { id: "detection", label: "Telemetry, Rules & ML" },
  { id: "governance", label: "Posture, Twin & Blockchain" },
];

const SEQUENCE_STAGES = [
  { id: "stage-overview", num: "01", label: "Command Overview" },
  { id: "stage-localization", num: "02", label: "System Localization" },
  { id: "stage-graph", num: "03", label: "Live Threat Graph" },
  { id: "stage-agents", num: "04", label: "8-Agent Evidence" },
  { id: "stage-soar", num: "05", label: "Twin & SOAR" },
  { id: "stage-governance", num: "06", label: "Predictive & Blockchain" },
];

class UIErrorBoundary extends Component<
  { children: ReactNode; onReset: () => void },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: ReactNode; onReset: () => void }) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(err: Error) {
    return { hasError: true, message: err?.message || "Unexpected rendering error" };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("SENTINEL-X UI ErrorBoundary caught:", error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="card" style={{ margin: 24, borderColor: "var(--danger)" }}>
          <h3 style={{ color: "#fecdd3" }}>Console View Recovered Safely</h3>
          <p className="muted">
            A component failed while rendering this view: <span className="mono">{this.state.message}</span>
          </p>
          <button
            className="primary"
            onClick={() => {
              this.setState({ hasError: false, message: "" });
              this.props.onReset();
            }}
          >
            Reload SOC View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function RevealBlock({ id, children }: { id: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [visible, setVisible] = useState(id === "stage-overview");

  useEffect(() => {
    const fallback = setTimeout(() => setVisible(true), 250);
    const el = ref.current;
    if (!el) return () => clearTimeout(fallback);
    const obs = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) setVisible(true);
        }
      },
      { threshold: 0.04 }
    );
    obs.observe(el);
    return () => {
      clearTimeout(fallback);
      obs.disconnect();
    };
  }, []);

  return (
    <div id={id} ref={ref} className={`reveal-section ${visible ? "reveal-visible" : ""}`}>
      {children}
    </div>
  );
}

type GovernanceSubView = "predictive" | "twin" | "blockchain";

export default function App() {
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("sx_token") || "");
  const [role, setRole] = useState<string>(() => sessionStorage.getItem("sx_role") || "");
  const [username, setUsername] = useState<string>("admin");
  const [password, setPassword] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [activeTab, setActiveTab] = useState<NavTabId>("workbench");
  const [activeStage, setActiveStage] = useState<string>("stage-overview");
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

  // Track which scroll sequence stage is currently centered in viewport
  useEffect(() => {
    if (!token || activeTab !== "workbench") return;
    const obs = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting && entry.target.id) {
            setActiveStage(entry.target.id);
          }
        }
      },
      { rootMargin: "-28% 0px -55% 0px", threshold: 0.01 }
    );

    for (const s of SEQUENCE_STAGES) {
      const el = document.getElementById(s.id);
      if (el) obs.observe(el);
    }
    return () => obs.disconnect();
  }, [token, activeTab, snapshot]);

  function scrollToStage(stageId: string) {
    setActiveTab("workbench");
    setActiveStage(stageId);
    setTimeout(() => {
      const el = document.getElementById(stageId);
      if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 40);
  }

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
          position: "relative",
          display: "grid",
          placeItems: "center",
          padding: 20,
          overflow: "hidden",
        }}
      >
        <div style={{ position: "absolute", inset: 0, opacity: 0.55, pointerEvents: "none" }}>
          <DottedTerrainCanvas height={720} active />
        </div>
        <div
          className="card card-emerald-glow"
          style={{ maxWidth: 460, width: "100%", padding: 28, position: "relative", zIndex: 2 }}
        >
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

  return (
    <div className="cmd-shell">
      {/* Top Global Bar matching reference aesthetic */}
      <header className="topbar-pro">
        <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
          <div className="brand-title">
            <span className="brand-dot" />
            <span>SENTINEL-X</span>
          </div>
          <div className="ctx-strip">
            <span>
              Team: <strong>SOC-Tier2</strong>
            </span>
            <span>
              Location: <strong>Global</strong>
            </span>
            <span>
              Incidents: <strong>{snapshot?.counts.cases ?? 0}</strong>
            </span>
            <span>
              Audit:{" "}
              <strong style={{ color: snapshot?.audit_verify.valid ? "#34d399" : "#f43f5e" }}>
                {snapshot?.audit_verify.valid ? "VALID" : "CHECK"}
              </strong>
            </span>
            <span>
              Role: <strong>{role || snapshot?.user.role}</strong>
            </span>
          </div>
        </div>

        <nav className="mode-pills">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              className={`mode-pill ${activeTab === item.id ? "active" : ""}`}
              onClick={() => setActiveTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
          <button className="primary sm" disabled={busy} onClick={handleSeedDemo}>
            {busy ? "Seeding..." : "Seed Demo"}
          </button>
          <button className="sm" onClick={() => refreshSnapshot(token)}>
            Refresh
          </button>
          <button
            className="sm"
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

      {/* Sequence Progress Rail when in Guided Sequence mode */}
      {activeTab === "workbench" && (
        <div className="seq-rail">
          <span className="mono muted" style={{ fontSize: "0.7rem", marginRight: 4 }}>
            SOC SEQUENCE:
          </span>
          {SEQUENCE_STAGES.map((stage) => (
            <button
              key={stage.id}
              className={`seq-step-btn ${activeStage === stage.id ? "active" : ""}`}
              onClick={() => scrollToStage(stage.id)}
            >
              <span className="seq-num">{stage.num}</span>
              <span>{stage.label}</span>
            </button>
          ))}
        </div>
      )}

      <main className="content-wrap">
        <UIErrorBoundary
          onReset={() => {
            setActiveTab("workbench");
            refreshSnapshot(token);
          }}
        >
        {error && <div className="error-banner">{error}</div>}

        {activeTab === "workbench" && (
          <>
            {/* STAGE 01: Reference-Video Bento Command Overview */}
            <RevealBlock id="stage-overview">
              <ReferenceHeroConsole
                token={token}
                snapshot={snapshot}
                selectedCaseId={selectedCaseId}
                onSelectCase={setSelectedCaseId}
                onJumpToStage={scrollToStage}
                onOpenFullGraph={() => setActiveTab("graph")}
                onRefresh={() => refreshSnapshot(token)}
                onError={setError}
              />
            </RevealBlock>

            {/* STAGE 02-05: Unified Localization, Live Case Graph, 8-Agent Verification & Safe SOAR */}
            <div className="stage-banner">
              <div>
                <span className="stage-kicker">
                  <span className="live-dot" />
                  STAGES 02 &rarr; 05 // UNIFIED INCIDENT RESOLUTION WORKBENCH
                </span>
                <h2 style={{ margin: "4px 0 0", fontSize: "1.18rem" }}>
                  Precision System Localization, Live Case Graph &amp; Twin Containment
                </h2>
              </div>
              <span className="muted">
                All co-occurring problems solved together from grounded evidence
              </span>
            </div>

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

            {/* STAGE 06: Predictive Risk, Validation & Merkle Blockchain Verification */}
            <RevealBlock id="stage-governance">
              <div className="stage-banner" style={{ marginTop: 28 }}>
                <div>
                  <span className="stage-kicker">
                    STAGE 06 // PREDICTIVE THREAT FORECAST, NIST POSTURE &amp; BLOCKCHAIN AUDIT
                  </span>
                  <h2 style={{ margin: "4px 0 0", fontSize: "1.18rem" }}>
                    Governance, Continuous Validation &amp; Cryptographic Provenance
                  </h2>
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <button
                    className={`sm ${govView === "predictive" ? "primary" : ""}`}
                    onClick={() => setGovView("predictive")}
                  >
                    Predictive &amp; NIST Posture
                  </button>
                  <button
                    className={`sm ${govView === "twin" ? "primary" : ""}`}
                    onClick={() => setGovView("twin")}
                  >
                    Digital Twin Topology
                  </button>
                  <button
                    className={`sm ${govView === "blockchain" ? "primary" : ""}`}
                    onClick={() => setGovView("blockchain")}
                  >
                    Merkle Blockchain Audit
                  </button>
                </div>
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
            </RevealBlock>
          </>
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
        </UIErrorBoundary>
      </main>
    </div>
  );
}
