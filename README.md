<div align="center">
  <img src="ui/src/app/icon.svg" alt="AmberLock Logo" width="56" height="56" />
  <h1>AmberLock</h1>
  <p><strong>Zero-trust runtime firewall for any AI / MCP agent server (AWS and non-AWS).</strong></p>

  <p>
    <a href="https://github.com/DeepaprakashRajaram/amberlock/actions/workflows/ci.yml">
      <img src="https://github.com/DeepaprakashRajaram/amberlock/actions/workflows/ci.yml/badge.svg" alt="AmberLock CI" />
    </a>
    <img src="https://img.shields.io/badge/python-3.11%2B-111111?style=flat" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/tests-34%20passing-ef233c?style=flat" alt="34 tests passing" />
    <img src="https://img.shields.io/badge/version-0.2.0-111111?style=flat" alt="v0.2.0" />
  </p>
</div>

AmberLock sits between AI coding/ops agents (**Claude Code**, **Google Antigravity**, **OpenAI Codex CLI**, **Cursor**, **VS Code Copilot**, **Windsurf**, **Gemini CLI**) and Model Context Protocol (MCP) servers—blocking indirect prompt injection, silent tool rug pulls, encoded secret exfiltration, SSRF, and path traversal **outside the LLM**.

---

## Install

### Linux / macOS
```bash
curl -fsSL https://raw.githubusercontent.com/DeepaprakashRajaram/amberlock/main/install.sh | bash
# Or from a local clone:
./install.sh
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/DeepaprakashRajaram/amberlock/main/install.ps1 | iex
# Or from a local clone:
.\install.ps1
```

Both installers prefer `uv tool install` when available, otherwise create an isolated virtualenv in `~/.amberlock/venv` without modifying system Python, and run `amberlock doctor` to verify.

---

## Quick Start

Run the instant 6-scenario terminal demo (no AWS credentials required):
```bash
amberlock demo
```

Wrap **any real stdio MCP server** (Filesystem, GitHub, Slack, Vault, Postgres, or AWS MCP):
```bash
amberlock wrap \
  --control-plane http://127.0.0.1:8000 \
  --workspace-root . \
  -- npx -y @modelcontextprotocol/server-filesystem .
```

Start the centralized Control Plane and Red Noir console:
```bash
# Terminal 1: FastAPI Control Plane & Streamable HTTP /mcp gateway (port 8000)
amberlock serve --port 8000

# Terminal 2: Next.js Red Noir Console (port 3000)
cd ui && npm install && npm run dev
```

---

## Connect Your Harness

| Harness | Setup Command / Config Path |
| :--- | :--- |
| **Claude Code** | `claude mcp add amberlock -- amberlock stdio` |
| **OpenAI Codex CLI** | `codex mcp add amberlock -- amberlock stdio` (`~/.codex/config.toml`) |
| **Google Antigravity** | `amberlock config --client antigravity` → `~/.gemini/config/mcp_config.json` |
| **Cursor** | `amberlock config --client cursor` → `~/.cursor/mcp.json` |
| **VS Code Copilot** | `amberlock config --client vscode` → `.vscode/mcp.json` |
| **Windsurf** | `amberlock config --client windsurf` → `~/.codeium/windsurf/mcp_config.json` |
| **Gemini CLI** | `amberlock config --client gemini_cli` → `~/.gemini/settings.json` |
| **Streamable HTTP** | `http://127.0.0.1:8000/mcp` |

Print all portable snippets at once: `amberlock config --client all`.

---

## How the 6 Gates Work

Every `tools/call` passes through a single fail-closed Hexagonal core (`FirewallProxy`):

| Gate | Protection |
| :--- | :--- |
| **1 — Schema Integrity** | Constant-time SHA-256 verification against persistent `~/.amberlock/pins.json` (or DynamoDB in `aws` mode); rejects day-zero poisoned descriptions and `inputSchema` entries before pinning; quarantines offline drift for operator review (`amberlock quarantine` / `amberlock approve <tool>`). |
| **1B — Argument Scoping** | Enforces S3 bucket naming/prefix allowlists, recursive nested path-traversal checks (`.ssh`, `.env`, `..`, `--workspace-root`), and SSRF blocking (IPv4-mapped IPv6, decimal/hex IPs, cloud metadata, `file://`/`gopher://`). |
| **2A — Guardrails & De-Obfuscation** | NFKC + zero-width Unicode normalization (`ensure_ascii=False`), 2-pass recursive URL → comment → Base64/URL-safe Base64 → Hex decoding, ROT13 override checks, and inline AWS key/email redaction. Upgrades to **Amazon Bedrock Guardrails** in `AMBERLOCK_MODE=aws`. |
| **2B — Secret Lineage** | Tracks raw, reversed, Base64, Hex, URL-encoded, and split-half variants of values returned by secret/vault/token/credential tools and blocks outbound `EXFIL_SINK` leaks—even on `CLEAN` sessions. |
| **3 — Monotonic Taint + Cedar** | Latches `TAINTED_UNTRUSTED` one-way (thread-safe locally / DynamoDB conditional writes in `aws` mode) and enforces formal **Cedar** policies (`policies/amberlock.cedar` / **Amazon Verified Permissions**). |
| **3B — HITL & Tool Cloaking** | Rejects untrusted client `approved_by_human` booleans; requires server-issued, single-use, TTL, argument-bound HMAC tokens (`POST /approvals/issue`, Bearer-authenticated). Dynamically hides high-risk tools from tainted `tools/list`, blocks unsolicited server-initiated RPCs (`-32005`), and enforces `max_tool_output_chars`. |

> [!NOTE]
> Telemetry forwarding (`ForwardingAuditLog`) writes locally synchronously and mirrors to the Control Plane off-thread on a bounded daemon queue—an unreachable Control Plane never stalls tool calls.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `amberlock wrap -- <cmd>` | Proxy any real stdio MCP server through all 6 gates |
| `amberlock stdio` | Run the built-in MCP server over `stdin`/`stdout` |
| `amberlock serve` | Run FastAPI Control Plane, `/mcp`, `/mcp/jsonrpc`, and `/audit/sarif` |
| `amberlock quarantine` | Inspect quarantined/drifted tools with old-vs-new manifest diff |
| `amberlock approve <tool>` | Approve a reviewed quarantined tool (Guardrail-checked unless `--force`) |
| `amberlock pins` / `revoke <tool>` | List or unpin persistently approved tools |
| `amberlock doctor` | Check config, auth token, pin store, AWS creds, and Control Plane health |
| `amberlock config --client <name>` | Print portable client setup snippets |
| `amberlock demo` | Run the 6-scenario attack-vs-defense terminal demo |

---

## Repository Layout

```text
.
├── install.sh / install.ps1     # Isolated cross-platform installers
├── amberlock.yaml               # Declarative runtime config (env vars override)
├── policies/                    # Cedar policy & schema
├── src/amberlock/
│   ├── domain/                  # Models, invariants, HMAC approval authority
│   ├── ports/                   # Hexagonal interfaces
│   ├── use_cases/               # FirewallProxy, SchemaRegistry, AttackSimulator
│   └── adapters/                # stdio/wrap proxy, FastAPI, local & AWS adapters
├── ui/                          # Next.js 15 Red Noir Web Control Plane
├── infra/                       # Pure-boto3 AWS bootstrap, preflight & teardown
├── scripts/                     # Replicable eval harness & AWS live smoke test
├── tests/                       # Unit, real-protocol E2E & red-team corpus
├── results/eval_report.json     # Machine-readable benchmark output
└── docs/                        # ARCHITECTURE.md, BENCHMARKS.md, SECURITY.md
```

---

## Verification & Benchmarks

Reproduce the full test suite and red-team corpus locally:
```bash
python -m pip install -e ".[dev]"
python -m pytest -v
python scripts/run_eval.py
```

Current verified metrics ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) · [`results/eval_report.json`](results/eval_report.json)):
- **Tests:** `34/34` passing (unit + real OS-piped `stdio`/`wrap` subprocess + live Uvicorn HTTP + concurrency)
- **Attack Recall:** `40/40 (100.0%)`
- **Benign Controls:** `8/8` (`0.0%` false-positive rate)
- **Fail-Closed Outage Checks:** `5/5` (`DENY` / `FAIL_CLOSED_ERROR`)
- **Local Proxy Overhead (`n=1000`):** `p50=0.102 ms · p95=0.164 ms · p99=0.222 ms`

> [!IMPORTANT]
> **Live AWS Proof ([`results/aws_live_proof.json`](results/aws_live_proof.json)):** Tested live against **Amazon DynamoDB** (`us-east-1`, AWS Academy Learner Lab, account `****7218`): `AmberLock_Tools`, `AmberLock_Taint`, and `AmberLock_Audit` (`PAY_PER_REQUEST`, `ACTIVE`) passed **5/5** checks including live `MCP-010` rug-pull blocking, atomic `ConditionExpression` taint-downgrade blocking (`243.83 ms`), and append-only audit-overwrite blocking (`ConditionalCheckFailedException`, `257.54 ms`). **Amazon Verified Permissions** and **Amazon Bedrock Guardrails** returned `AccessDeniedException` under Learner Lab SCPs and transparently fell back to the local Cedar/Guardrail adapters (full AWS mode works on standard AWS accounts).

> [!NOTE]
> CI and benchmark corpus metrics (`docs/BENCHMARKS.md`) run against local deterministic mirrors so evaluators can reproduce them at \$0 cost without AWS credentials. To provision/test on your own AWS account: copy `.env.example` to `.env`, set `AMBERLOCK_ADMIN_TOKEN`, run `python infra/bootstrap_aws.py` and `python scripts/smoke_test_aws.py`, then clean up with `python infra/teardown_aws.py`.

> [!WARNING]
> Always set `AMBERLOCK_ADMIN_TOKEN` when running `amberlock serve`. `POST /approvals/issue` fails closed (`503`) if unset and returns `401` on invalid Bearer tokens.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Hexagonal architecture & ADRs
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Full benchmark scorecard & reproduction steps
- [docs/SECURITY.md](docs/SECURITY.md) — Gate-by-gate competitive teardown, known limits & AWS proof status
