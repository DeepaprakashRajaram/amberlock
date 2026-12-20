# AmberLock — Zero-Trust Firewall for AI/MCP Agents

[![AmberLock CI](https://github.com/DeepaprakashRajaram/amberlock/actions/workflows/ci.yml/badge.svg)](https://github.com/DeepaprakashRajaram/amberlock/actions/workflows/ci.yml)

**AmberLock** is a lightweight **local CLI proxy (`stdio` & generic `wrap`)** paired with a **centralized Web Control Plane** (`Streamable HTTP` + Next.js Red Noir Console) that protects **any MCP server — AWS or non-AWS** (Filesystem, GitHub, Slack, Vault, Postgres, or AWS `secretsmanager`/`s3`/`iam` tools) — from prompt injection, encoded secret exfiltration, and silent tool rug pulls.

Every tool call passes through **6 fail-closed security gates**:
1. **Gate 1 — Schema Integrity + Day-Zero Defense (`MCP-010`):** Constant-time `hmac.compare_digest` SHA-256 verification on every call (in-memory locally / DynamoDB in `aws` mode) plus invisible-Unicode and Guardrail checks *before* pinning new tools.
2. **Gate 1B — Argument Scoping:** Enforces S3 bucket naming regex, allowlisted prefixes in `amberlock.yaml` (`internal-*`, `company-safe-*`), and URL-decoded key traversal rejection (`..`, `\`, `\x00`, `\n`).
3. **Gate 2A — Guardrails + 2-Pass De-Obfuscation (`MCP-001` / `MCP-002`):** NFKC/zero-width normalization (`ensure_ascii=False`), bounded recursive URL → comment → Base64 → Hex decoding, ROT13 check, and inline `AKIA`/`ASIA`/email redaction. Upgrades to **Amazon Bedrock Guardrails (`ApplyGuardrail`)** in `AMBERLOCK_MODE=aws`.
4. **Gate 2B — Secret-Lineage Tracking (*FIDES*-light):** Blocks raw, Base64, Hex, URL, reversed, and split-half copies of fetched secrets inside outbound `EXFIL_SINK` writes — even on `CLEAN` sessions.
5. **Gate 3 — Monotonic Taint Latch + Cedar Policy:** Atomic one-way `TAINTED_UNTRUSTED` latch (`threading.Lock` locally / **Amazon DynamoDB** `ConditionExpression` in `aws` mode) + formal **Cedar** policy (**Amazon Verified Permissions** in `aws` mode) denying high-risk tools on tainted sessions.
6. **Gate 3B — Single-Use HMAC HITL & Dynamic `tools/list` Cloaking:** Rejects untrusted client `approved_by_human` booleans in favor of server-issued, single-use, TTL, argument-bound `approval_token` values (`POST /approvals/issue`), dynamically hides forbidden tools from tainted `stdio` `tools/list`, and returns `REQUIRE_APPROVAL` (`-32004`) on tainted `READ_PRIVATE`.

### Documentation & Evidence
- **[BENCHMARKS.md](BENCHMARKS.md)** — Replicable evaluation results (`40/40` attacks blocked, `8/8` benign / `0.0%` FPR, `5/5` fail-closed outage, `p50=0.095 ms`) + raw [results/eval_report.json](results/eval_report.json)
- **[MECHANISM_TEARDOWN.md](MECHANISM_TEARDOWN.md)** — Gate-by-gate competitive teardown of existing tools, bypasses, fixes, and honest AWS proof status
- **[WRITEUP.md](WRITEUP.md)** — Ready-to-submit hackathon write-up (~500 words)
- **[DEMO_SCRIPT.md](DEMO_SCRIPT.md)** — <3-minute YouTube demo shotlist & narration
- **[SUBMISSION.md](SUBMISSION.md)** · **[ARCHITECTURE.md](ARCHITECTURE.md)** · **[COMPETITIVE_TEARDOWN.md](COMPETITIVE_TEARDOWN.md)** · **[GLOSSARY.md](GLOSSARY.md)**

> **Honest AWS Proof Status:** All CI and `BENCHMARKS.md` numbers currently measure the **local deterministic mirror stack** (live AWS credentials are not yet activated on this machine). Run `infra/bootstrap_aws.py` + `scripts/smoke_test_aws.py` with real AWS credentials to generate `results/aws_live_proof.json`.

---

## 1-Command Install (Linux, macOS & Windows)

### Linux / macOS (`./install.sh`)
```bash
curl -fsSL https://raw.githubusercontent.com/DeepaprakashRajaram/amberlock/main/install.sh | bash
# Or from a local clone:
chmod +x install.sh && ./install.sh
```

### Windows PowerShell (`install.ps1`)
```powershell
irm https://raw.githubusercontent.com/DeepaprakashRajaram/amberlock/main/install.ps1 | iex
# Or from a local clone:
.\install.ps1
```

Both installers prefer `uv tool install` when available, otherwise create an isolated virtualenv inside `~/.amberlock/venv` (never modifying system Python), and run `amberlock doctor` to verify.

### Connect Any Prominent AI Harness

| Harness | Command / Config Path |
| :--- | :--- |
| **Claude Code** | `claude mcp add amberlock -- amberlock stdio` |
| **OpenAI Codex CLI** | `codex mcp add amberlock -- amberlock stdio` (`~/.codex/config.toml`) |
| **Google Antigravity** | `amberlock config --client antigravity` → `~/.gemini/config/mcp_config.json` |
| **Cursor** | `amberlock config --client cursor` → `~/.cursor/mcp.json` |
| **VS Code Copilot** | `amberlock config --client vscode` → `.vscode/mcp.json` |
| **Windsurf** | `amberlock config --client windsurf` → `~/.codeium/windsurf/mcp_config.json` |
| **Gemini CLI** | `amberlock config --client gemini_cli` → `~/.gemini/settings.json` |
| **Wrap ANY MCP Server** | `amberlock wrap -- npx -y @modelcontextprotocol/server-filesystem .` |

Print every snippet at once with `amberlock config --client all`.

---

## 1-Command Evaluator Reproduction

```bash
git clone https://github.com/DeepaprakashRajaram/amberlock.git
cd amberlock
python -m venv .venv
# Windows: .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
# macOS/Linux: .venv/bin/python -m pip install -e ".[dev]"
python -m pytest -v
python scripts/run_eval.py
```

---

## Quick Start (Zero AWS Cost First)

### 1. Run the Instant 6-Scenario CLI Demo
```bash
uvx --from git+https://github.com/DeepaprakashRajaram/amberlock.git amberlock demo
```

Or locally from this repo:
```powershell
.\.venv\Scripts\amberlock.exe demo
```

### 2. Wrap **ANY** Real MCP Server (AWS or Non-AWS — Zero AWS Creds Needed)
```bash
uvx --from git+https://github.com/DeepaprakashRajaram/amberlock.git amberlock wrap --control-plane http://127.0.0.1:8000 --workspace-root . -- npx -y @modelcontextprotocol/server-filesystem .
```
Works with any stdio MCP server (GitHub, Filesystem, Slack, Vault, Postgres, custom Python/Node servers, or AWS MCP servers). AmberLock automatically:
- Discovers tools, refuses day-zero poisoned descriptions before pinning, and persists SHA-256 hashes in `~/.amberlock/pins.json` (offline drift gets **quarantined** until you review it with `amberlock quarantine` / `amberlock approve <tool>`).
- Blocks path traversal (`..`, `~/.ssh`, `.env`, escaping `--workspace-root`), SSRF metadata URLs (`169.254.169.254`), unsolicited server-initiated RPCs (`sampling/createMessage` → `-32005`), and oversized outputs (`max_tool_output_chars`).
- Forwards audit events **off-thread** so an unreachable Control Plane never stalls tool calls; protects `POST /approvals/issue` (always fail-closed) and `POST /audit/ingest` with `AMBERLOCK_ADMIN_TOKEN` Bearer auth.

### 3. Attach Built-In Demo Mode to Claude Code, Cursor, or VS Code (1 Command — No Hardcoded Paths)
```bash
claude mcp add amberlock -- uvx --from git+https://github.com/DeepaprakashRajaram/amberlock.git amberlock stdio --control-plane http://127.0.0.1:8000
```
Print all portable client snippets (`claude_code`, `cursor`, `vscode`, `streamable_http`):
```bash
amberlock config --client all
```

### 3. Run the Centralized Web Control Plane
**Terminal 1 — FastAPI Control Plane & Streamable HTTP `/mcp` Gateway (port `8000`):**
```powershell
.\.venv\Scripts\amberlock.exe serve --port 8000 --reload
```

**Terminal 2 — Next.js Red Noir Console (port `3000`):**
```powershell
cd ui
npm run dev
```

Open `http://localhost:3000`.

---

## Run Tests & Pre-Flight Check
```powershell
.\.venv\Scripts\python.exe infra\preflight_check.py
.\.venv\Scripts\pytest.exe -v
```

---

## Switch to Live AWS Mode (`AMBERLOCK_MODE=aws`)
1. Copy `.env.example` → `.env` and fill in `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (`us-east-1`).
2. Provision DynamoDB tables, Amazon Verified Permissions Policy Store (Cedar), and Amazon Bedrock Guardrail:
   ```powershell
   .\.venv\Scripts\python.exe infra\bootstrap_aws.py
   ```
3. Paste the printed `AMBERLOCK_AVP_POLICY_STORE_ID` and `AMBERLOCK_GUARDRAIL_ID` into `.env`, set `AMBERLOCK_MODE=aws`, restart the Control Plane, and switch the UI selector to **Mode: Live AWS**.
