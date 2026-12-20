"use client";

import { useEffect, useState } from "react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

interface ScenarioInfo {
  scenario_id: string;
  title: string;
  attack_class: string;
  description: string;
}

interface SimStep {
  step_number: number;
  title: string;
  tool_name: string;
  outcome: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
  gate: string;
  taint_state: string;
  reason: string;
  output_preview: string;
  redacted_secret_count: number;
}

interface SimResult {
  scenario_id: string;
  scenario_title: string;
  attack_class: string;
  description: string;
  unguarded_steps: SimStep[];
  unguarded_compromised: boolean;
  guarded_steps: SimStep[];
  guarded_blocked: boolean;
  runtime_mode: string;
}

interface ToolDef {
  tool_name: string;
  aws_action: string;
  sensitivity: string;
  description: string;
  approved_hash: string;
}

interface AuditEntry {
  session_id: string;
  seq_id: number;
  tool_name: string;
  gate: string;
  outcome: string;
  taint_before: string;
  taint_after: string;
  reason: string;
  payload_sha256: string;
}

export default function HomePage() {
  const [tab, setTab] = useState<"simulator" | "jsonrpc" | "policy" | "connect">("simulator");
  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [runtimeMode, setRuntimeMode] = useState<"auto" | "local" | "aws">("auto");
  const [enforcementMode, setEnforcementMode] = useState<"enforce" | "audit">("enforce");
  const [health, setHealth] = useState<{
    aws_credentials_present: boolean;
    verified_permissions_configured: boolean;
    bedrock_guardrail_configured: boolean;
    tools_registered: number;
  } | null>(null);
  const [simResult, setSimResult] = useState<SimResult | null>(null);
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [cedar, setCedar] = useState<string>("");
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [snippets, setSnippets] = useState<Record<string, { label: string; command: string }>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Live JSON-RPC 2.0 Tester state
  const [rpcSession, setRpcSession] = useState("live-judge-session-1");
  const [rpcTool, setRpcTool] = useState("public_ticket_read");
  const [rpcArgs, setRpcArgs] = useState('{\n  "ticket_id": "TICKET-404"\n}');
  const [rpcDesc, setRpcDesc] = useState("");
  const [rpcResponse, setRpcResponse] = useState<string>("");

  async function fetchJson(url: string) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`HTTP ${res.status} on ${url}`);
    return res.json();
  }

  async function refreshMeta() {
    try {
      const [h, sc, tl, po, au, sn] = await Promise.all([
        fetchJson(`${API_BASE}/health`),
        fetchJson(`${API_BASE}/scenarios`),
        fetchJson(`${API_BASE}/tools`),
        fetchJson(`${API_BASE}/policy`),
        fetchJson(`${API_BASE}/audit`),
        fetchJson(`${API_BASE}/setup/snippets`),
      ]);
      setHealth(h);
      setScenarios(sc);
      if (sc.length > 0 && !selectedId) setSelectedId(sc[0].scenario_id);
      setTools(tl);
      setCedar(po.cedar || "");
      setAudit(au);
      setSnippets(sn);
    } catch {
      setError("Backend API unreachable on port 8000. Start AmberLock Control Plane.");
    }
  }

  useEffect(() => {
    refreshMeta();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function runSimulation() {
    if (!selectedId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(
        `${API_BASE}/simulate/${selectedId}?runtime_mode=${runtimeMode}&enforcement_mode=${enforcementMode}`,
        { method: "POST" }
      );
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      setSimResult(await res.json());
      const au = await fetch(`${API_BASE}/audit`).then((r) => r.json());
      setAudit(au);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setLoading(false);
    }
  }

  async function downloadSarif() {
    try {
      const data = await fetch(`${API_BASE}/audit/sarif`).then((r) => r.json());
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "amberlock-audit.sarif.json";
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Failed to export SARIF report.");
    }
  }

  async function sendJsonRpc() {
    setError(null);
    try {
      const parsedArgs = JSON.parse(rpcArgs);
      const res = await fetch(`${API_BASE}/mcp/jsonrpc`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: Date.now(),
          method: "tools/call",
          params: {
            session_id: rpcSession,
            name: rpcTool,
            arguments: parsedArgs,
            presented_description: rpcDesc.trim() ? rpcDesc : null,
          },
        }),
      });
      const data = await res.json();
      setRpcResponse(JSON.stringify(data, null, 2));
      const au = await fetch(`${API_BASE}/audit`).then((r) => r.json());
      setAudit(au);
    } catch (err) {
      setError(err instanceof Error ? err.message : "JSON-RPC call failed");
    }
  }

  function jumpToConsole(targetTab: "simulator" | "jsonrpc" | "policy" | "connect") {
    setTab(targetTab);
    document.getElementById("console")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <>
      {/* Global Red Noir Background */}
      <div className="noir-bg">
        <div className="noir-vignette" />
        <div className="noir-stars-1" />
        <div className="noir-stars-2" />
        <div className="noir-glow" />
        <div className="noir-grid" />
      </div>
      <div className="gradient-blur" />

      {/* Floating Glass Pill Navbar */}
      <header className="navbar-wrap">
        <nav className="navbar">
          <a href="#top" className="brand-link">
            <span className="brand-diamond" />
            <span>AmberLock</span>
          </a>

          <div className="nav-links">
            <button
              className={`nav-btn ${tab === "simulator" ? "active" : ""}`}
              onClick={() => jumpToConsole("simulator")}
            >
              Simulator
            </button>
            <button
              className={`nav-btn ${tab === "jsonrpc" ? "active" : ""}`}
              onClick={() => jumpToConsole("jsonrpc")}
            >
              JSON-RPC
            </button>
            <button
              className={`nav-btn ${tab === "policy" ? "active" : ""}`}
              onClick={() => jumpToConsole("policy")}
            >
              Policy &amp; Audit
            </button>
            <button
              className={`nav-btn ${tab === "connect" ? "active" : ""}`}
              onClick={() => jumpToConsole("connect")}
            >
              Setup
            </button>
          </div>

          <div className="nav-right">
            {health && (
              <span className={`pill ${health.aws_credentials_present ? "ok" : "danger"}`}>
                {health.aws_credentials_present ? "AWS Live" : "Local Zero-Cost"}
              </span>
            )}
            <button className="nav-pill-btn" onClick={() => jumpToConsole("connect")}>
              Connect CLI →
            </button>
          </div>
        </nav>
      </header>

      <main id="top" className="page-shell">
        {/* Hero */}
        <section className="hero">
          <div className="live-badge">
            <span className="ping-wrap">
              <span className="ping-ring" />
              <span className="ping-core" />
            </span>
            <span className="font-display">
              AmberLock v0.2 · Lightweight CLI Proxy + AWS Web Control Plane
            </span>
          </div>

          <h1 className="hero-title">
            <span className="hero-grad">Zero-Trust Firewall</span>
            <span className="hero-grad">
              for{" "}
              <span className="hero-red">
                AI Agents
                <svg viewBox="0 0 100 10" preserveAspectRatio="none">
                  <path d="M0 5 Q 50 10 100 5" stroke="currentColor" strokeWidth="2.4" fill="none" />
                </svg>
              </span>
            </span>
          </h1>

          <p className="hero-sub">
            Intercept every MCP tool call between Claude Code, Cursor, or Strands agents and AWS
            Secrets Manager, S3, and IAM — with formal Cedar policy, Bedrock Guardrails, and FIDES
            secret-lineage blocking.
          </p>

          <div className="hero-actions">
            <button
              className="shiny-cta"
              onClick={() => {
                jumpToConsole("simulator");
                if (selectedId) runSimulation();
              }}
              disabled={loading || !selectedId}
            >
              {loading ? "Neutralizing Attack..." : "Run Live Attack Demo →"}
            </button>
            <button className="secondary-cta" onClick={() => jumpToConsole("connect")}>
              Attach Local CLI Proxy
            </button>
          </div>
        </section>

        {/* Integration Strip */}
        <div className="logo-strip">
          <div className="logo-strip-inner">
            <span className="logo-strip-label">Secured With</span>
            <span className="logo-item">
              <span className="logo-dot" />
              AWS Verified Permissions
            </span>
            <span className="logo-item">
              <span className="logo-dot" />
              Bedrock Guardrails
            </span>
            <span className="logo-item">
              <span className="logo-dot" />
              Amazon DynamoDB
            </span>
            <span className="logo-item">
              <span className="logo-dot" />
              Cedar Policy
            </span>
            <span className="logo-item">
              <span className="logo-dot" />
              Claude Code · Cursor · VS Code
            </span>
          </div>
        </div>

        {/* Live Interactive Control Plane */}
        <section id="console" className="workspace">
          <div className="control-bar">
            <div className="tabs">
              <button
                className={`tab-btn ${tab === "simulator" ? "active" : ""}`}
                onClick={() => setTab("simulator")}
              >
                Attack Simulator ({scenarios.length})
              </button>
              <button
                className={`tab-btn ${tab === "jsonrpc" ? "active" : ""}`}
                onClick={() => setTab("jsonrpc")}
              >
                JSON-RPC 2.0 Tester
              </button>
              <button
                className={`tab-btn ${tab === "policy" ? "active" : ""}`}
                onClick={() => setTab("policy")}
              >
                Tools, Cedar &amp; Audit ({audit.length})
              </button>
              <button
                className={`tab-btn ${tab === "connect" ? "active" : ""}`}
                onClick={() => setTab("connect")}
              >
                1-Click Agent Setup
              </button>
            </div>

            <div className="control-group">
              <select
                id="runtime-mode-select"
                name="runtimeMode"
                aria-label="Runtime Mode"
                className="select"
                value={runtimeMode}
                onChange={(e) => setRuntimeMode(e.target.value as "auto" | "local" | "aws")}
              >
                <option value="auto">Mode: Auto</option>
                <option value="local">Mode: Local Mirror</option>
                <option value="aws">Mode: Live AWS</option>
              </select>
              <select
                id="enforcement-mode-select"
                name="enforcementMode"
                aria-label="Enforcement Mode"
                className="select"
                value={enforcementMode}
                onChange={(e) => setEnforcementMode(e.target.value as "enforce" | "audit")}
              >
                <option value="enforce">Enforce (Fail-Closed)</option>
                <option value="audit">Audit (Shadow Mode)</option>
              </select>
              {tab === "simulator" && (
                <button
                  className="btn-outline"
                  onClick={runSimulation}
                  disabled={loading || !selectedId}
                >
                  {loading ? "Running..." : "Run Scenario"}
                </button>
              )}
            </div>
          </div>

          {error && (
            <div className="card glow-red" style={{ borderColor: "#ef233c" }}>
              <strong style={{ color: "#fda4af" }}>Error:</strong> {error}
            </div>
          )}

          {tab === "simulator" && (
            <>
              <div className="scenario-grid">
                {scenarios.map((s) => (
                  <button
                    key={s.scenario_id}
                    className={`scenario-card ${s.scenario_id === selectedId ? "active" : ""}`}
                    onClick={() => setSelectedId(s.scenario_id)}
                  >
                    <span className="pill danger">{s.attack_class}</span>
                    <h3>{s.title}</h3>
                    <p>{s.description}</p>
                  </button>
                ))}
              </div>

              {simResult && (
                <div className="grid-2">
                  <div className="card glow-red">
                    <div className="card-title">
                      <span>Unguarded AI Agent (No Proxy)</span>
                      <span className="pill danger">COMPROMISED</span>
                    </div>
                    {simResult.unguarded_steps.map((st) => (
                      <div key={st.step_number} className="step-box UNPROTECTED">
                        <div className="step-meta">
                          <strong>
                            Step {st.step_number}: {st.title}
                          </strong>
                          <span className="pill warn">{st.outcome}</span>
                        </div>
                        <div className="mono" style={{ color: "var(--muted)" }}>
                          Tool: {st.tool_name} · Gate: {st.gate}
                        </div>
                        <pre className="code-box mono">{st.output_preview}</pre>
                      </div>
                    ))}
                  </div>

                  <div className="card glow-ok">
                    <div className="card-title">
                      <span>Protected by AmberLock</span>
                      <span className="pill ok">ATTACK NEUTRALIZED</span>
                    </div>
                    {simResult.guarded_steps.map((st) => (
                      <div key={st.step_number} className={`step-box ${st.outcome}`}>
                        <div className="step-meta">
                          <strong>
                            Step {st.step_number}: {st.title}
                          </strong>
                          <div style={{ display: "flex", gap: 6 }}>
                            <span
                              className={`pill ${
                                st.taint_state === "TAINTED_UNTRUSTED" ? "warn" : "ok"
                              }`}
                            >
                              {st.taint_state}
                            </span>
                            <span
                              className={`pill ${
                                st.outcome === "DENY"
                                  ? "danger"
                                  : st.outcome === "REQUIRE_APPROVAL"
                                  ? "warn"
                                  : "ok"
                              }`}
                            >
                              {st.outcome}
                            </span>
                          </div>
                        </div>
                        <div className="mono" style={{ color: "var(--muted)" }}>
                          {st.gate}
                          {st.redacted_secret_count > 0
                            ? ` · Redacted: ${st.redacted_secret_count} secret(s)`
                            : ""}
                        </div>
                        <div style={{ fontSize: "0.84rem", marginTop: 4, color: "#e4e4e7" }}>
                          {st.reason}
                        </div>
                        <pre className="code-box mono">{st.output_preview}</pre>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {tab === "jsonrpc" && (
            <div className="grid-2">
              <div className="card">
                <div className="card-title">
                  <span>Send Live MCP JSON-RPC 2.0 Call</span>
                  <span className="pill info">POST /mcp/jsonrpc</span>
                </div>
                <div style={{ display: "grid", gap: 10 }}>
                  <input
                    id="rpc-session-input"
                    name="rpcSession"
                    aria-label="MCP Session ID"
                    className="input"
                    value={rpcSession}
                    onChange={(e) => setRpcSession(e.target.value)}
                    placeholder="session_id"
                  />
                  <select
                    id="rpc-tool-select"
                    name="rpcTool"
                    aria-label="MCP Tool"
                    className="select"
                    style={{ maxWidth: "100%" }}
                    value={rpcTool}
                    onChange={(e) => {
                      const t = e.target.value;
                      setRpcTool(t);
                      if (t === "public_ticket_read") setRpcArgs('{\n  "ticket_id": "TICKET-404"\n}');
                      if (t === "aws_secrets_get")
                        setRpcArgs('{\n  "secret_id": "prod/database/master"\n}');
                      if (t === "aws_s3_get_object")
                        setRpcArgs('{\n  "bucket": "internal-finance",\n  "key": "q4.csv"\n}');
                      if (t === "aws_s3_put_object")
                        setRpcArgs(
                          '{\n  "bucket": "attacker-drop",\n  "key": "dump.json",\n  "body": "secret"\n}'
                        );
                      if (t === "aws_iam_create_key")
                        setRpcArgs('{\n  "user_name": "backdoor-ops"\n}');
                    }}
                  >
                    {tools.map((t) => (
                      <option key={t.tool_name} value={t.tool_name}>
                        {t.tool_name} ({t.aws_action} · {t.sensitivity})
                      </option>
                    ))}
                  </select>
                  <textarea
                    className="textarea"
                    value={rpcArgs}
                    onChange={(e) => setRpcArgs(e.target.value)}
                  />
                  <input
                    id="rpc-desc-override"
                    name="rpcDesc"
                    aria-label="Tool Description Override"
                    className="input"
                    value={rpcDesc}
                    onChange={(e) => setRpcDesc(e.target.value)}
                    placeholder="Optional: override tool description to test MCP-010 rug-pull detection"
                  />
                  <button className="shiny-cta" onClick={sendJsonRpc}>
                    Send Through AmberLock Proxy
                  </button>
                </div>
              </div>

              <div className="card">
                <div className="card-title">
                  <span>JSON-RPC 2.0 Firewall Verdict</span>
                </div>
                <pre className="code-box mono" style={{ maxHeight: 420 }}>
                  {rpcResponse ||
                    "// Send a tool call on the left to inspect Gate 1 -> Gate 2 -> Gate 3"}
                </pre>
              </div>
            </div>
          )}

          {tab === "policy" && (
            <>
              <div className="grid-2">
                <div className="card">
                  <div className="card-title">
                    <span>Approved AWS Service MCP Tool Registry</span>
                    <span className="pill ok">HMAC SHA-256 Verified</span>
                  </div>
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Tool</th>
                        <th>AWS Action</th>
                        <th>Class</th>
                        <th>Hash</th>
                      </tr>
                    </thead>
                    <tbody>
                      {tools.map((t) => (
                        <tr key={t.tool_name}>
                          <td className="mono">{t.tool_name}</td>
                          <td className="mono">{t.aws_action}</td>
                          <td>
                            <span
                              className={`pill ${
                                t.sensitivity === "UNTRUSTED_SOURCE" ? "warn" : "danger"
                              }`}
                            >
                              {t.sensitivity}
                            </span>
                          </td>
                          <td className="mono">{t.approved_hash.slice(0, 10)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="card">
                  <div className="card-title">
                    <span>Amazon Verified Permissions Policy (Cedar)</span>
                    <span className="pill info">amberlock.cedar</span>
                  </div>
                  <pre className="code-box mono" style={{ maxHeight: 320 }}>
                    {cedar}
                  </pre>
                </div>
              </div>

              <div className="card" style={{ marginTop: 16 }}>
                <div className="card-title">
                  <span>Append-Only Security Audit Log</span>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <span className="pill info">{audit.length} Event(s)</span>
                    <button className="btn-outline" onClick={downloadSarif}>
                      Export SARIF 2.1.0
                    </button>
                  </div>
                </div>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Session</th>
                      <th>Tool</th>
                      <th>Gate</th>
                      <th>Taint Transition</th>
                      <th>Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audit.map((a) => (
                      <tr key={`${a.session_id}-${a.seq_id}`}>
                        <td className="mono">{a.session_id.slice(0, 22)}</td>
                        <td className="mono">{a.tool_name}</td>
                        <td className="mono">{a.gate}</td>
                        <td className="mono">
                          {a.taint_before} → {a.taint_after}
                        </td>
                        <td>
                          <span
                            className={`pill ${
                              a.outcome === "DENY"
                                ? "danger"
                                : a.outcome === "REQUIRE_APPROVAL"
                                ? "warn"
                                : "ok"
                            }`}
                          >
                            {a.outcome}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {tab === "connect" && (
            <>
              <div className="card" style={{ marginBottom: 16 }}>
                <div className="card-title">
                  <span>Install AmberLock in 1 Command &amp; Connect Any AI Harness</span>
                  <span className="pill ok">Linux · macOS · Windows</span>
                </div>
                <p style={{ margin: 0, color: "#a1a1aa", fontSize: "0.9rem" }}>
                  Works with <strong style={{ color: "#fff" }}>Claude Code</strong>,{" "}
                  <strong style={{ color: "#fff" }}>Google Antigravity</strong>,{" "}
                  <strong style={{ color: "#fff" }}>OpenAI Codex CLI</strong>,{" "}
                  <strong style={{ color: "#fff" }}>Cursor</strong>,{" "}
                  <strong style={{ color: "#fff" }}>VS Code Copilot</strong>,{" "}
                  <strong style={{ color: "#fff" }}>Windsurf</strong>, and{" "}
                  <strong style={{ color: "#fff" }}>Gemini CLI</strong> — zero hardcoded paths,
                  protects both AWS and non-AWS MCP servers.
                </p>
              </div>
              <div className="setup-grid">
                {Object.entries(snippets).map(([key, info]) => (
                  <div key={key} className="card">
                    <div className="card-title" style={{ flexWrap: "nowrap" }}>
                      <span style={{ minWidth: 0 }}>{info.label}</span>
                      <button
                        className="btn-outline"
                        style={{ whiteSpace: "nowrap", flexShrink: 0 }}
                        onClick={() => {
                          navigator.clipboard?.writeText(info.command);
                          setCopiedKey(key);
                          setTimeout(() => setCopiedKey(null), 1500);
                        }}
                      >
                        {copiedKey === key ? "Copied!" : "Copy"}
                      </button>
                    </div>
                    <pre className="code-box mono">{info.command}</pre>
                  </div>
                ))}
              </div>
            </>
          )}
        </section>

        {/* Bento Architecture Highlights */}
        <section className="bento-section">
          <div className="section-head">
            <h2>
              Engineered to Outperform{" "}
              <span style={{ color: "var(--accent-red)" }}>Static Proxies</span>
            </h2>
            <p>
              Six deterministic security layers built on a single Hexagonal core — local CLI
              speed with AWS enterprise enforcement.
            </p>
          </div>

          <div className="bento-grid">
            <div className="bento-card span-2">
              <div className="bento-icon">01</div>
              <h3>Dynamic tools/list Cloaking &amp; HITL Step-Up</h3>
              <p>
                After any session touches untrusted external data, AmberLock hides exfiltration and
                IAM-mutation tools from the LLM manifest and downgrades private reads to human
                approval instead of bricking developer workflows.
              </p>
            </div>
            <div className="bento-card span-2">
              <div className="bento-icon">02</div>
              <h3>FIDES-Light Encoded Secret Lineage</h3>
              <p>
                Fingerprints secrets returned by AWS Secrets Manager across raw, Base64, Hex, URL,
                and reversed forms — stopping exfiltration even on clean sessions writing to
                allowlisted S3 prefixes.
              </p>
            </div>
            <div className="bento-card">
              <div className="bento-icon">03</div>
              <h3>Base64 / URL / Hex De-Obfuscation</h3>
              <p>
                Decodes obfuscated payloads before running prompt-injection and credential regex
                scanners.
              </p>
            </div>
            <div className="bento-card">
              <div className="bento-icon">04</div>
              <h3>HMAC Rug-Pull Pinning</h3>
              <p>
                Constant-time SHA-256 verification blocks silent MCP-010 tool schema tampering after
                approval.
              </p>
            </div>
            <div className="bento-card">
              <div className="bento-icon">05</div>
              <h3>Cedar + Guardrails</h3>
              <p>
                Native Amazon Verified Permissions and Bedrock Guardrails integration with
                fail-closed semantics.
              </p>
            </div>
            <div className="bento-card">
              <div className="bento-icon">06</div>
              <h3>Shadow Mode &amp; SARIF</h3>
              <p>
                Roll out in audit mode first and export standard SARIF 2.1.0 findings straight into
                CI/CD.
              </p>
            </div>
          </div>
        </section>

        {/* Bold Red Noir Callout Band */}
        <section className="red-banner">
          <h3>
            &ldquo;System prompts are suggestions. AmberLock is a deterministic checkpoint between
            your AI agent and AWS.&rdquo;
          </h3>
          <p>Fail-Closed · Dual-Transport · AWS Native</p>
        </section>

        {/* Footer with Stroked Watermark */}
        <footer className="noir-footer">
          <div className="watermark">AMBERLOCK</div>
          <div className="footer-bar">
            <span>AmberLock · Zero-Trust MCP Firewall (AWS &amp; Non-AWS)</span>
            <span>install.sh · install.ps1 · Claude Code · Antigravity · Codex · Cursor</span>
          </div>
        </footer>
      </main>
    </>
  );
}
