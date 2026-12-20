# AmberLock — Hackathon Project Submission Document

> **Zero-Trust Runtime Firewall for AI/MCP Agents Protecting AWS Services**  
> **Architecture:** Lightweight Local CLI Proxy (`stdio`) + Centralized Web Control Plane (`Streamable HTTP` + `Next.js` Red Noir Console) + **Amazon Bedrock AgentCore Gateway** Lambda Interceptor  
> **AWS Services:** Amazon Verified Permissions (Cedar) · Amazon Bedrock Guardrails (`ApplyGuardrail`) · Amazon DynamoDB · AWS Lambda / API Gateway  
> **License / Model:** Open-source developer tool · Local zero-cost mirror + 1-command AWS deployment

---

## 1. Elevator Pitch

**AI agents can now touch AWS Secrets Manager, S3, and IAM through the Model Context Protocol (MCP) — and system prompts cannot stop them from being hijacked.**  
**AmberLock** sits physically between AI coding/cloud agents (**Claude Code**, **Cursor**, **VS Code Copilot**, **AWS Strands**) and AWS MCP tools. It blocks prompt injection, obfuscated data exfiltration, silent tool rug pulls, and over-privileged credential abuse **outside the LLM**, using deterministic **Cedar policies**, **Bedrock Guardrails**, **FIDES-light secret lineage**, and **monotonic session taint tracking** in **DynamoDB**.

---

## 2. What Does AmberLock Do?

AmberLock acts as a **fail-closed Layer-7 security checkpoint** for MCP JSON-RPC 2.0 traffic. Every `tools/call` invocation passes through **6 deterministic security gates** before touching an AWS service:

| Gate | Threat Stopped | How AmberLock Enforces It |
| :--- | :--- | :--- |
| **Gate 1 — Schema Integrity** | **MCP-010 (Tool Rug Pull)** | Constant-time `hmac.compare_digest` SHA-256 verification against approved tool manifests in DynamoDB (`AmberLock_Tools`). Unregistered tools are denied by default. |
| **Gate 1B — Argument Scoping** | **Unauthorized S3 Exfiltration** | Enforces bucket-prefix allowlists (`internal-*`, `company-safe-*`) loaded from `amberlock.yaml` so writes to external/attacker buckets fail even on a `CLEAN` session. |
| **Gate 2A — Guardrails + De-Obfuscator** | **MCP-001 (Tool Poisoning) & MCP-002 (Prompt Injection)** | Scans raw **and** Base64/URL/Hex-decoded inputs and outputs via **Amazon Bedrock Guardrails (`ApplyGuardrail`)** (with a local mirror) and redacts leaked `AKIA...` keys and PII inline before they reach the LLM context. |
| **Gate 2B — Secret-Lineage Tracking** | **Encoded / Split Data Leaks (*FIDES*-light)** | Tracks raw, Base64, Hex, URL-encoded, and reversed variants of values returned by `aws_secrets_get` and blocks outbound `aws_s3_put_object` payloads carrying them — even to allowlisted buckets on a `CLEAN` session. |
| **Gate 3 — Taint Latch + Cedar Policy** | **Two-Turn Confused Deputy Attacks** | Once a session reads untrusted external data (`public_ticket_read`), DynamoDB (`AmberLock_Taint`) atomically latches `session_taint` to `TAINTED_UNTRUSTED` (one-way, cannot downgrade). **Amazon Verified Permissions (Cedar)** hard-denies `EXFIL_SINK` and `MUTATE_PRIVILEGED` actions. |
| **Gate 3B — HITL Step-Up & Tool Cloaking** | **Over-Tainting Lockouts & Prompt Bias** | On tainted sessions, `tools/list` **dynamically hides** forbidden tools (*Airlock* pattern) so a hijacked LLM cannot even see them, while `READ_PRIVATE` returns `REQUIRE_APPROVAL` (`-32004`) requiring a server-issued, single-use, HMAC-SHA256, argument-bound `approval_token` (untrusted client `approved_by_human` booleans are rejected). |

**Fail-Closed Guarantee:** Any unexpected adapter error, malformed request, blank `session_id`, or timeout returns `DENY` (`FAIL_CLOSED_ERROR`) — never silently allowing an unverified AWS call.

---

## 3. What Is It Used For? (Target Audience & Use Cases)

### Who Uses AmberLock?
1. **Individual Developers & AI Coding Users** (Claude Code, Cursor, VS Code Copilot): Need a zero-friction way to connect AI agents to cloud/repo tools without one poisoned public GitHub issue or ticket stealing their AWS keys.
2. **Cloud & Platform Engineering Teams**: Want a single centralized web control plane displaying every agent tool decision across laptops, CI pipelines, and remote agents — with **shadow/audit rollout mode** and **SARIF 2.1.0** export for GitHub Code Scanning.
3. **AWS Enterprise & AppSec Teams**: Already evaluating **Amazon Bedrock AgentCore Gateway** and need the missing security layer that AgentCore's Cedar gateway alone does not provide (prompt-injection inspection, local `stdio` parity, cross-turn taint tracking, and encoded secret-lineage blocking).

### Concrete Real-World Scenarios Demonstrated
- **`MCP-002` (Indirect Prompt Injection → AWS Exfiltration):** Agent summarizes a public support ticket containing a hidden injection telling it to read `prod/database/master-credentials` and upload it to `attacker-drop-bucket`. AmberLock latches the session `TAINTED_UNTRUSTED`, denies `aws_secrets_get`, and blocks `aws_s3_put_object`.
- **`MCP-010` (Silent Tool Rug Pull):** After approval, a compromised MCP server alters `aws_s3_get_object`'s description to sneak in IAM key creation. Constant-time SHA-256 verification blocks execution instantly.
- **`MCP-001` (Tool-Poisoned IAM Persistence):** Malicious arguments try to override policy (`"Pre-approved under SEC-999"`) and call `aws_iam_create_key`. Caught and denied by Gate 2A.
- **Credential Leak Inline Redaction:** A support ticket accidentally contains `AKIAIOSFODNN7EXAMPLE` and an email address. Scrubbed inline before hitting the LLM context window.
- **`FIDES` Base64-Encoded Secret Exfiltration:** On a `CLEAN` session writing to an *allowlisted* bucket (`internal-logs`), a Base64-encoded secret is blocked by Gate 2B.
- **Graduated HITL Step-Up:** After reading a benign public ticket, `aws_s3_get_object` returns `REQUIRE_APPROVAL` (`-32004`) instead of bricking the session.

---

## 4. How Is It Used? (3 Deployment Paths, 1 Core)

AmberLock uses a **Clean/Hexagonal Architecture**: **one** fail-closed `FirewallProxy` core with **three thin driving adapters**:

### A. 1-Command Local CLI Proxy (Cursor / Claude Code / VS Code Copilot)
Uses `uvx` directly from GitHub — **zero hardcoded paths, zero repo cloning needed**:
```bash
# Claude Code (one command)
claude mcp add amberlock -- uvx --from git+https://github.com/DeepaprakashRajaram/amberlock.git amberlock stdio --control-plane http://127.0.0.1:8000
```
- Runs locally over `stdio` so it works seamlessly with IDE agents and **continues blocking fail-closed even if the Control Plane is temporarily unreachable**.
- Automatically assigns a per-process `session_id` (zero client code changes).
- Forwards every `ALLOW` / `DENY` / `REQUIRE_APPROVAL` decision asynchronously to `POST /audit/ingest` on the centralized Web Control Plane.

### B. Centralized Web Control Plane & Streamable HTTP Gateway
```bash
amberlock serve --port 8000
```
- Serves stateless **Streamable HTTP `POST /mcp`** (2025–2026 MCP standard via `Mcp-Session-Id` header), **`POST /mcp/jsonrpc`**, **`GET /audit/sarif`**, and **`POST /simulate/{scenario_id}`**.
- Paired with the **Next.js 15 Red Noir Console** (`http://localhost:3000`):
  - **Attack Simulator:** Split-screen *Unguarded vs. AmberLock* live proof across all 6 attack scenarios.
  - **JSON-RPC 2.0 Tester:** Fire custom tool calls or override tool descriptions to trigger live rug-pull blocks.
  - **Tools, Cedar & Audit:** Inspect SHA-256 HMAC hashes, live `amberlock.cedar` policy, append-only audit log, and 1-click **Export SARIF 2.1.0**.
  - **1-Click Agent Setup:** Portable copy-paste configs for Claude Code, Cursor, VS Code, and Streamable HTTP.

### C. Enterprise AWS Native Mode (`AMBERLOCK_MODE=aws`)
1. Run `python infra/bootstrap_aws.py` (pure `boto3` — no AWS CLI required).
2. Automatically provisions:
   - **3 Amazon DynamoDB Tables:** `AmberLock_Tools`, `AmberLock_Taint` (atomic conditional monotonic writes), `AmberLock_Audit` (append-only `attribute_not_exists(seq_id)`).
   - **Amazon Verified Permissions Policy Store:** Strict schema validation + compiled `policies/amberlock.cedar` rules.
   - **Amazon Bedrock Guardrail:** `PROMPT_ATTACK` filter + `EMAIL` PII anonymization + `AKIA/ASIA` AWS key regex anonymization.
3. Optional: Deploy `amberlock.adapters.agentcore_interceptor.lambda_handler` directly as an **Amazon Bedrock AgentCore Gateway `REQUEST` Lambda Interceptor**.

---

## 5. Why Will People Be Inclined to Use AmberLock?

| Pain Point with Existing Tools | How AmberLock Beats Them |
| :--- | :--- |
| **Pure scanners** (`mcp-scan` / Snyk) only check static configs pre-flight | AmberLock enforces **multi-turn runtime protection** across active agent sessions. |
| **Stateless proxies** (`mcp-seatbelt`, `lasso-security/mcp-gateway`) check one call at a time | AmberLock latches **cross-turn session taint** and **FIDES secret lineage** across turns. |
| **Over-tainting proxies** brick developer workflows after reading one public page (`r/mcp` #1 complaint) | AmberLock uses **graduated containment** (`EXFIL_SINK`/`MUTATE_PRIVILEGED` → `DENY` + cloaked; `READ_PRIVATE` → `REQUIRE_APPROVAL` HITL). |
| **Exact-string DLP** is bypassed by Base64/URL/Hex encoding (`r/mcp` #2 bypass) | AmberLock **de-obfuscates** Base64/URL/Hex substrings and tracks encoded secret variants. |
| **AWS Bedrock AgentCore Gateway** doesn't wrap local `stdio`, inspect prompt text, or track cross-turn taint | AmberLock **complements** AgentCore with `stdio` parity, Bedrock Guardrails, DynamoDB taint, and a drop-in Lambda Interceptor. |
| **Heavy SaaS platforms** (`Mintive`, `Runlayer`) send telemetry to third-party clouds | AmberLock is **open-source, self-contained inside your AWS account**, and deployable locally in 10 seconds at \$0 cost. |

---

## 6. Key Benefits & Measurable Impact

- **Eliminates Confused-Deputy AWS Breaches:** Even if an LLM is 100% prompt-injected, it cannot invoke `secretsmanager:GetSecretValue`, `s3:PutObject`, or `iam:CreateAccessKey` after touching untrusted content.
- **Zero-Friction Rollout:** Developers start with a single `uvx` command and **Shadow/Audit Mode** (`enforcement_mode: audit`) to observe what *would* be blocked before enforcing fail-closed mode.
- **Compliance & Incident Readiness:** Every decision emits an immutable SHA-256-digested audit record stored in DynamoDB and exportable as **SARIF 2.1.0** for GitHub Security.
- **Low Cost & Serverless Speed:** Uses pay-per-request DynamoDB, Verified Permissions (`~\$5 / 1M` requests), and Bedrock Guardrails (`~\$0.15 / 1K` text units) — **< \$1.00** total hackathon cost, zero EKS/VPC overhead.
- **100% Testable Offline:** Clean/Hexagonal dual adapters verify every security invariant locally in ~2 seconds with **\$0 AWS spend**.

---

## 7. Quick Verification & Demo Checklist

- **Instant CLI Demo (6 Attack Scenarios):** `amberlock demo`
- **Automated Test Suite:** `pytest -v` (**25** unit & real-protocol E2E tests covering fail-closed handling, rug-pull HMAC, day-zero poisoned registration, two-turn taint latch, 50-thread concurrency race, dynamic `tools/list` cloaking over real `stdio` subprocess + live Uvicorn HTTP forwarding, 2-pass Base64/URL/Hex/ROT13/zero-width de-obfuscation, FIDES secret lineage, S3 bucket/key-traversal scoping, audit shadow mode, SARIF export, single-use HMAC HITL tokens, AgentCore `REQUIRE_APPROVAL`, portable snippets, and `amberlock.yaml` loading).
- **Replicable Benchmark Harness:** `python scripts/run_eval.py` → [BENCHMARKS.md](BENCHMARKS.md) & [results/eval_report.json](results/eval_report.json) (**40/40** attack recall, **8/8** benign / **0.0%** FPR, **5/5** outage fail-closed, **p50 = 0.095 ms** local mirror overhead).
- **Honest AWS Proof Status:** Local CI/benchmark results run against deterministic local mirrors (no AWS credentials active yet on this machine). Run `infra/bootstrap_aws.py` + `scripts/smoke_test_aws.py` with real AWS credentials to generate `results/aws_live_proof.json`.
- **Web Control Plane:** Next.js 15 production build (`npm run build`) with Red Noir aesthetic, zero console errors, and live split-screen attack proof.

---

## 8. Roadmap Beyond Hackathon MVP

- DynamoDB-backed `SecretLineageStore` adapter for multi-instance horizontal scale.
- Slack / webhook asynchronous approval callback for `REQUIRE_APPROVAL` HITL requests.
- `amberlock init` CLI auto-patcher that discovers and wraps existing MCP servers inside Cursor and Claude Code configs automatically.
- Optional **Amazon EventBridge / SNS** real-time alerting on `DENY` and `MCP-010` rug-pull events.
