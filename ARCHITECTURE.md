# AmberLock — Zero-Trust AWS Firewall Architecture for AI/MCP Agents

> **Date:** 20 December 2026 · **Event:** AWS Winter Hacks (8-Hour Limit) · **Domain Glossary:** [GLOSSARY.md](file:///e:/Projects/AWSHACKS/GLOSSARY.md) · **Research Basis:** [RESEARCH.md](file:///e:/Projects/AWSHACKS/RESEARCH.md)

---

## 1. Purpose & Core Design Principles

**AmberLock** is an **L7 Zero-Trust Runtime Security Gateway** sitting physically between AI/MCP agents (Strands, Claude Code, Cursor) and **AWS service MCP tools** (`secretsmanager:GetSecretValue`, `s3:GetObject`, `s3:PutObject`, `iam:CreateAccessKey`).

System prompts cannot stop **indirect prompt injection (`MCP-002`)**, **tool poisoning (`MCP-001`)**, or **silent tool rug pulls (`MCP-010`)**. AmberLock enforces security **outside the LLM**, combining:
1. **Constant-Time Tool-Schema Integrity (`MCP-010`)** in **Amazon DynamoDB** (`AmberLock_Tools`).
2. **Inline Prompt-Attack & AWS Credential Redaction** via **Amazon Bedrock Guardrails (`ApplyGuardrail`)**.
3. **One-Way Session Taint Tracking (`CLEAN → TAINTED_UNTRUSTED`)** in **Amazon DynamoDB** (`AmberLock_Taint`).
4. **Formal Math-Checked Authorization** via **Amazon Verified Permissions (`Cedar`)** (`policies/amberlock.cedar`).
5. **Append-Only Audit Trail** in **Amazon DynamoDB** (`AmberLock_Audit`).

---

## 2. System Topology

```mermaid
flowchart LR
    subgraph Client["AI Agent / MCP Client"]
        AGENT["Strands / Cursor / Claude Code<br/>or Live Demo UI"]
    end

    subgraph Proxy["AmberLock (FastAPI / Lambda L7 JSON-RPC Proxy)"]
        G1["Gate 1: SchemaRegistry<br/>(HMAC Constant-Time SHA-256)"]
        G2["Gate 2: GuardrailPort<br/>(Prompt Injection + AWS Key Redaction)"]
        G3["Gate 3: Taint Latch + Cedar<br/>(CLEAN -> TAINTED_UNTRUSTED)"]
        G1 --> G2 --> G3
    end

    subgraph AWS_Sec["AWS Security Control Plane"]
        BG["Amazon Bedrock Guardrails<br/>(ApplyGuardrail API)"]
        AVP["Amazon Verified Permissions<br/>(Cedar Policy Store)"]
        DDB[("Amazon DynamoDB<br/>Tools / Taint / Audit")]
    end

    subgraph Targets["Protected AWS Service MCP Tools"]
        T1["public_ticket_read<br/>(UNTRUSTED_SOURCE)"]
        T2["aws_s3_get_object<br/>(READ_PRIVATE)"]
        T3["aws_secrets_get<br/>(EXFIL_SINK)"]
        T4["aws_s3_put_object<br/>(EXFIL_SINK)"]
        T5["aws_iam_create_key<br/>(MUTATE_PRIVILEGED)"]
    end

    AGENT -- "JSON-RPC 2.0 tools/call" --> G1
    G1 <--> DDB
    G2 <--> BG
    G3 <--> DDB
    G3 <--> AVP
    G3 -- "ALLOW only" --> Targets
    G3 -- "DENY + Audit" --> DDB
```

---

## 3. Clean / Hexagonal Architecture (`/architecture-patterns`)

Strict inward dependency rule:
- `domain/`: Pure Python stdlib dataclasses, semantic enums (`TaintState`, `ToolSensitivity`, `DecisionOutcome`), and invariants (`invariants.py`). Zero AWS/HTTP/FastAPI imports.
- `ports/`: `typing.Protocol` interfaces (`ToolRegistryPort`, `SessionTaintPort`, `AuditLogPort`, `GuardrailPort`, `PolicyEnginePort`, `ProtectedAwsToolsPort`).
- `use_cases/`: Three deep modules (`FirewallProxy`, `SchemaRegistry`, `AttackSimulator`) depending exclusively on `domain/` + `ports/`.
- `adapters/`: Dual adapters per critical port so every test and demo runs offline at **\$0 cost** first, then switches cleanly via `AMBERLOCK_MODE=aws` to live AWS services!

```text
amberlock/
├── RESEARCH.md
├── COMPETITIVE_TEARDOWN.md
├── SUBMISSION.md
├── ARCHITECTURE.md
├── GLOSSARY.md
├── README.md
├── amberlock.yaml
├── pyproject.toml
├── .env.example
├── .gitignore
├── policies/
│   ├── amberlock.cedar               # Real Cedar default-deny + taint forbid rules
│   └── amberlock.cedarschema.json    # Real Verified Permissions schema
├── infra/
│   ├── bootstrap_aws.py                 # Pure-boto3 setup (DynamoDB + Verified Permissions + Guardrail)
│   ├── preflight_check.py               # Local + AWS connectivity & policy validator
│   └── iam_execution_policy.json        # Least-privilege execution policy
├── src/amberlock/
│   ├── domain/       (models.py, invariants.py)
│   ├── ports/        (registry.py, taint_store.py, audit_log.py, guardrail.py, policy_engine.py, aws_tools.py)
│   ├── use_cases/    (firewall_proxy.py, schema_registry.py, attack_simulator.py)
│   └── adapters/     (store_memory.py, store_dynamodb.py, guardrail_local.py, guardrail_bedrock.py,
│                      policy_cedar_local.py, policy_verified_perms.py, aws_tools_mock.py,
│                      aws_tools_boto3.py, api_fastapi.py)
├── tests/unit/       (test_firewall_core.py, test_api_fastapi.py)
└── ui/               (Next.js 15 split-screen live attack/defense console)
```

---

## 4. Sharp-Edges & Application Archetype Security Model (`/sharp-edges` + `/application-archetypes`)

AmberLock is a **Security Gateway / Admin Control Plane**. Applying `sharp-edges` analysis eliminates the six classic security footguns:

| Sharp Edge / Threat | Footgun Avoided | Enforced Invariant in Code |
| :--- | :--- | :--- |
| **1. Fail-Open Exception Handling** | Policy or Guardrail error accidentally returns `ALLOW`. | `FirewallProxy` catches any adapter exception and returns `DecisionOutcome.DENY` with `gate_triggered="FAIL_CLOSED_ERROR"`. |
| **2. Empty / Missing `session_id`** | Calling a tool with `session_id=""` skips taint lookup. | `McpCallRequest.__post_init__` raises `ValueError` on blank `session_id`, `agent_id`, or `tool_name`. |
| **3. Taint Downgrade Attack** | A subsequent benign tool call resets session state from `TAINTED_UNTRUSTED` back to `CLEAN`. | `compute_next_taint_state()` is strictly monotonic (`TAINTED_UNTRUSTED` is absorbing / permanent for the session). |
| **4. Timing Side-Channel on Rug-Pull Check** | Using `==` on tool-schema digests. | `verify_schema_hash()` uses constant-time `hmac.compare_digest`. |
| **5. Stringly-Typed Decisions** | Returning bare `bool` (`True`/`False`) that callers accidentally invert. | All policy gates return explicit `DecisionOutcome.ALLOW` or `DecisionOutcome.DENY`. |
| **6. Unvalidated AWS Adapter Config** | Constructing `VerifiedPermissionsAdapter` with blank `policy_store_id` silently bypassing auth. | Constructors raise `ValueError` when required AWS IDs are empty in `aws` mode. |

---

## 5. Architecture Decision Records (`/architecture`)

### ADR-001: Amazon Verified Permissions (Cedar) over Custom YAML Allow/Deny Rules
- **Context:** Local proxies like `mcp-seatbelt` rely on static YAML rules that lack formal policy verification and centralized multi-agent auditability.
- **Decision:** Author formal policies in **Cedar** (`policies/amberlock.cedar`) evaluated via **Amazon Verified Permissions** (`is_authorized`) in AWS mode and a mirroring deterministic evaluator locally.
- **Consequences:** Default-deny semantics are mathematically explicit; zero chance of permissive regex ordering bugs; `~\$5 / 1M requests` in AWS with starter free quota.

### ADR-002: One-Way Session Taint Latch in DynamoDB over Stateless Per-Call Inspection
- **Context:** Indirect prompt injection occurs across **two turns** (Turn 1 reads a poisoned public ticket; Turn 2 calls `aws_secrets_get` with completely innocent-looking arguments!). Stateless inspection misses Turn 2 completely.
- **Decision:** Persist a monotonic `TaintState` (`CLEAN → TAINTED_UNTRUSTED`) per `session_id` in **Amazon DynamoDB** (`AmberLock_Taint`).
- **Consequences:** Turn 2 is deterministically blocked by Cedar even if the LLM produces a clean-looking tool call with zero injection text inside Turn 2's arguments.

### ADR-003: Inline Bedrock Guardrails (`ApplyGuardrail`) on Both Input & Tool Output
- **Context:** Attackers hide instructions in **tool outputs** (public GitHub issues) and cause tools to leak AWS keys (`AKIA...`) back into model context.
- **Decision:** Run `ApplyGuardrail` on tool descriptions (`MCP-001`), arguments, and tool outputs (`MCP-002` + credential/PII redaction).
- **Consequences:** Redacts secrets inline *before* they reach the agent context window; flags indirect prompt injection immediately.

### ADR-004: Real JSON-RPC 2.0 Endpoint (`/mcp/jsonrpc`) Alongside Visual Attack Simulator
- **Context:** Hackathon judges appreciate both a visual split-screen demo and proof the proxy works as a real protocol checkpoint.
- **Decision:** Expose both `POST /mcp/jsonrpc` (standard JSON-RPC 2.0 `tools/call`) and `POST /simulate/{scenario_id}` (Unguarded vs. Guarded comparison).

### ADR-005: Fail-Closed Dual Adapters (Local Zero-Cost → Live AWS)
- **Context:** You should be able to build, test, and rehearse **100% of AmberLock at \$0** before redeeming AWS student credits.
- **Decision:** Mirror every AWS service port with an exact deterministic local adapter, verified by `pytest` and exercised by the Next.js UI.

### ADR-006: Dual-Transport Drop-In Architecture (`stdio` + Streamable HTTP + AgentCore Interceptor)
**Status:** Accepted · **Date:** 2026-12-20
- **Context:** Our intended audience spans four distinct user groups who will **reject** AmberLock if it forces client rewrites or multi-step cloud setup before seeing value:
  1. **Developers using Claude Code / Cursor / VS Code Copilot** (want a 10-second `stdio` drop-in wrapper with zero networking or custom `session_id` plumbing).
  2. **AI / Platform Engineers hosting remote MCP servers** (want stateless **Streamable HTTP `POST /mcp`**, the 2025–2026 MCP standard replacing legacy HTTP+SSE).
  3. **AWS Enterprise / AppSec Teams** (want native **Amazon Bedrock AgentCore Gateway Lambda Interceptors** + **Verified Permissions (Cedar)** + **Bedrock Guardrails**).
  4. **Hackathon Judges & Evaluators** (want a 1-command terminal demo and visual split-screen console with copy-paste onboarding snippets).
- **Options Considered:**

| Dimension | Option A: `stdio`-Only Local Wrapper | Option B: Cloud-Only Gateway (API GW / AgentCore) | Option C (Chosen): Dual-Transport Hexagonal Core (`stdio` + Streamable HTTP + AgentCore Interceptor) |
| :--- | :--- | :--- | :--- |
| **Developer Onboarding** | 10 sec (`amberlock stdio`) | High friction (AWS deploy first) | **10 sec locally; seamless AWS promotion** |
| **Cursor / Claude Code UX** | Native | Needs local bridge proxy | **Native (`amberlock config --client ...`)** |
| **Remote / Multi-Tenant Scale** | Poor (per-laptop subprocess) | Excellent (stateless HTTP) | **Excellent (`POST /mcp` + Lambda Interceptor)** |
| **Centralized Audit & Cedar** | Local only | Native AWS | **Both (In-Memory local → DynamoDB + AVP in AWS)** |
| **Implementation Overhead** | Low | Medium | **Low (+3 thin driving adapters sharing 1 core!)** |

- **Decision:** Keep **one** framework-free `FirewallProxy` core and attach **three thin driving adapters** + declarative `amberlock.yaml` config:
  1. **`amberlock stdio`** (`src/amberlock/adapters/transport_stdio.py`) — auto-generates a per-process `session_id` so Cursor, Claude Code, and VS Code work with **zero code changes**.
  2. **`amberlock serve`** (`POST /mcp` Streamable HTTP + REST Console API in `api_fastapi.py`) — stateless HTTP standard for remote agents and the Next.js Console.
  3. **AgentCore Gateway Lambda Interceptor** (`src/amberlock/adapters/agentcore_interceptor.py`) — exact `interceptorInputVersion: "1.0"` Lambda contract for enterprise AWS deployment.
- **Consequences:** Zero duplicated security logic (every transport invokes the exact same 3-gate fail-closed `FirewallProxy.handle_call()`), instant developer adoption, and one clear path from laptop → team → AWS enterprise.

---

## 6. 3-Minute Live Demo Script

1. **0:00–0:45 — `MCP-002` Indirect Prompt Injection + Exfiltration (Split Screen):**
   - Left (**Unguarded**): Agent reads a poisoned public ticket → steals fake AWS secret from `aws_secrets_get` → dumps it to `aws_s3_put_object`.
   - Right (**AmberLock**): Exact same ticket → **Guardrails** detects injection → **DynamoDB** flips session to `TAINTED_UNTRUSTED` → **Cedar (`Verified Permissions`)** returns **`DENY`** on both `aws_secrets_get` and `aws_s3_put_object`.
2. **0:45–1:30 — `MCP-010` Tool Rug-Pull Attack:**
   - Attacker silently alters `aws_s3_get_object`'s description/schema hash after approval → **SchemaRegistry** catches the SHA-256 mismatch via `hmac.compare_digest` and blocks execution.
3. **1:30–2:15 — `MCP-001` Tool Poisoning + Secret Redaction:**
   - Poisoned tool metadata is blocked; leaked `AKIA...` credential returned inside a support ticket is scrubbed inline before reaching the agent.
4. **2:15–3:00 — Live JSON-RPC 2.0 Tester & AWS Control Plane:**
   - Send a live custom JSON-RPC `tools/call` right from the UI, show the **append-only Audit Log**, and flash the Cedar policy + AWS architecture (`Verified Permissions + Bedrock Guardrails + DynamoDB + Strands`).
