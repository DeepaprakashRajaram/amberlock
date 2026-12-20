# AmberLock — Mechanism-by-Mechanism Competitive Teardown

> **Purpose:** Evaluate existing tools, research papers, and cloud services for **each of AmberLock's 6 enforcement gates**, document real-world bypasses against them, and map them directly to the concrete hardening implemented in this repository.  
> **Evidence Discipline:** Every claim distinguishes between:
> - **Implemented & Locally Tested** (`src/amberlock/`, `tests/e2e/`, `BENCHMARKS.md`)
> - **Live AWS Proof Status** (`PENDING` — no AWS credentials present yet; ready via `scripts/smoke_test_aws.py`)

---

## Executive Reality Check: Local Proof vs. Live AWS Proof

| Layer | Current Status | Evidence |
| :--- | :--- | :--- |
| Core firewall (`FirewallProxy`), HMAC rug-pull pinning, S3 argument scoping, NFKC + 2-pass de-obfuscator, FIDES-light lineage, single-use HITL HMAC tokens, dynamic `tools/list` cloaking, SARIF export | **Implemented & Verified Locally** | `25/25` pytest tests (including real `stdio` subprocess + live Uvicorn HTTP server + 50-thread race test), `40/40` attack corpus, `8/8` benign (`0.0%` FPR), `5/5` outage fail-closed |
| Live **Amazon DynamoDB** (`ConditionExpression` atomic taint latch + append-only audit + hash pinning) | **LIVE VERIFIED (`us-east-1`, `****7218`)** | [`results/aws_live_proof.json`](../results/aws_live_proof.json) — 5/5 checks passed (`AmberLock_Tools`, `AmberLock_Taint`, `AmberLock_Audit` `ACTIVE`/`PAY_PER_REQUEST`; downgrade & audit-overwrite blocked via `ConditionalCheckFailedException`) |
| Live **Amazon Verified Permissions** (Cedar policy engine) | **Blocked by Learner Lab SCP (`AccessDeniedException`)** | Adapter ready in `src/amberlock/adapters/policy_verified_perms.py`; fell back to `LocalCedarPolicyEngine` inside AWS Academy Learner Lab |
| Live **Amazon Bedrock Guardrails** (`PROMPT_ATTACK` semantic classifier) | **Blocked by Learner Lab SCP (`AccessDeniedException`)** | Adapter ready in `src/amberlock/adapters/guardrail_bedrock.py`; fell back to `LocalGuardrailAdapter` inside AWS Academy Learner Lab |

> **Why hybrid live AWS proof?** In AWS Academy Learner Lab (`us-east-1`, account `****7218`), `dynamodb:*` is enabled while `verifiedpermissions:*` and `bedrock:*` are blocked by Lab SCPs (`AccessDeniedException`). Rather than fabricating results, [`results/aws_live_proof.json`](../results/aws_live_proof.json) records real AWS RequestIds and latencies for DynamoDB while explicitly labeling Verified Permissions and Bedrock Guardrails as local fallbacks until run on a standard AWS account.

---

## Gate 1 — Schema Pinning & Rug-Pull Defense (`MCP-010`)

- **Existing Tools & Prior Art:** `mcp-scan` (Invariant Labs), `mcp-shield`, `ToolHive`, `MCPProxy`, `Execlave`
- **Common Weaknesses / Bypasses:**
  1. **Point-in-time scanning:** Static scanners verify descriptions before install, leaving runtime `tools/list` mutations (rug pulls) undetected mid-session.
  2. **Day-zero poisoned registration:** Pinning a tool hash on first sight ("TOFU") locks in *already-poisoned* tool descriptions if no content inspection runs before pinning.
  3. **Invisible Unicode smuggling:** Zero-width characters (`\u200b`–`\u200f`, `\u202a`–`\u202e`, `\u2060`–`\u206f`, `\ufeff`) alter display vs. LLM tokenization or silently mutate hashes.
- **What AmberLock Implements Better:**
  - Constant-time hash verification via `hmac.compare_digest` on every single `tools/call` (`verify_schema_hash` in `src/amberlock/domain/invariants.py`).
  - Default-deny for unregistered tools (`GATE_1_SCHEMA_INTEGRITY`).
  - **Day-zero poisoning gate:** `SchemaRegistry.approve_tool()` (`src/amberlock/use_cases/schema_registry.py`) now rejects invisible Unicode and Guardrail-flagged descriptions *before* pinning a hash (verified by `test_day_zero_poisoned_tool_registration_rejected`).
- **Remaining Gap:** Local registry pins are stored in memory in local mode; multi-instance drift protection requires `AMBERLOCK_MODE=aws` (DynamoDB-backed registry).

---

## Gate 1B — Argument-Level S3 Bucket & Key Scoping

- **Existing Tools & Prior Art:** AWS IAM bucket policies, SCPs, basic regex parameter filters in MCP wrappers
- **Common Weaknesses / Bypasses:**
  1. Over-broad MCP credentials allow `s3:PutObject` to attacker-controlled or public buckets using the agent's IAM identity.
  2. Prefix-only checks (`bucket.startswith("internal-")`) miss invalid bucket names (`INTERNAL-UPPER`, `..`) and **URL-encoded path traversal** inside object keys (`%2e%2e/leak.txt`, backslashes, null bytes, newlines).
- **What AmberLock Implements Better:**
  - `validate_s3_write_target()` (`src/amberlock/domain/invariants.py`) enforces:
    - RFC/S3 bucket naming regex (`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`) and rejects `..`
    - Strict allowlist of bucket prefixes (`internal-`, `company-safe-`, configurable via `amberlock.yaml`)
    - `urllib.parse.unquote(key)` before rejecting `..`, `\`, `\x00`, and `\n` (verified by `s3-01` through `s3-06` in `tests/red_team/corpus.json`).
- **Remaining Gap:** Currently scoped to `aws_s3_put_object`; extending equivalent typed argument validators to IAM role ARNs, KMS keys, and VPC endpoints is a straightforward next step.

---

## Gate 2A — Guardrails & Obfuscation De-obfuscation

- **Existing Tools & Prior Art:** Amazon Bedrock Guardrails, `LLM Guard`, `Lakera Guard`, `Pangea AI Guard`
- **Common Weaknesses / Bypasses:**
  1. **Encoding bypasses (e.g., documented Bedrock Guardrails evasions by InTheCyber):** Double-Base64, URL-wrapped Base64, Hex, ROT13, HTML/block comments (`<!-- ... -->`, `/* ... */`), and zero-width Unicode split attack strings so single-pass classifiers miss them.
  2. **JSON-escaping blind spot (caught by AmberLock's own benchmark!):** Python's `json.dumps()` defaults to `ensure_ascii=True`, converting `\u200b` into the 6 literal ASCII characters `\\u200b` before scanning. Our red-team corpus case `obf-07` caught this exact bypass in `FirewallProxy.handle_call()` and we fixed it with `ensure_ascii=False`.
- **What AmberLock Implements Better:**
  - `LocalGuardrailAdapter` (`src/amberlock/adapters/guardrail_local.py`) performs:
    - Invisible Unicode detection + NFKC normalization (`normalize_security_text`)
    - Bounded 2-pass recursive decoding (`URL → comments → Base64 → Hex`)
    - ROT13 override check
    - Inline redaction of AWS access keys (`AKIA`/`ASIA`), `aws_secret_access_key`, and email PII
    - `ensure_ascii=False` in `FirewallProxy` so raw Unicode reaches the detector intact
  - Zero false positives on benign Web3 hex `txHash` and SHA-256 digests (`benign-06`, `benign-08` pass `ALLOW`).
- **Remaining Gap (Explicitly Logged):** Pure deterministic rules do **not** catch novel natural-language paraphrases without override keywords (`known-gap-01` in `BENCHMARKS.md`). Semantic classification requires **live Amazon Bedrock Guardrails (`PROMPT_ATTACK`)** in `AMBERLOCK_MODE=aws`.

---

## Gate 2B — FIDES-Light Outbound Secret-Lineage Blocking

- **Existing Tools & Prior Art:** Microsoft `FIDES`, Google DeepMind `CaMeL`, `Cordon`, Microsoft `Presidio`
- **Common Weaknesses / Bypasses:**
  1. **Regex DLP blindness:** Pattern matchers catch `AKIA...` but miss arbitrary DB passwords, API tokens, or session cookies retrieved from Secrets Manager.
  2. **Transform & split exfiltration:** Attackers bypass literal substring DLP by Base64/Hex/URL-encoding, reversing, or splitting a secret across chunks/whitespace before calling an exfiltration sink.
  3. **Heavyweight dual-LLM cost:** Full research systems (`CaMeL`, `FIDES`) require intrusive planner/quarantined-LLM rewrites that existing MCP clients cannot drop in easily.
- **What AmberLock Implements Better:**
  - Zero-LLM-rewrite proxy tracking: when `aws_secrets_get` returns data, `extract_secret_values()` + `build_secret_variants()` (`src/amberlock/domain/invariants.py`) record raw, reversed, Base64, Hex, URL-encoded, and split-half (`len >= 16`) variants per session.
  - `detect_lineage_leak()` normalizes NFKC/zero-width chars and collapses whitespace/underscores before matching outbound `EXFIL_SINK` payloads (blocks `fides-01` through `fides-05`: raw, Base64, Hex, reversed, and half-secret exfiltration even on a `CLEAN` session!).
  - Thread-safe via `threading.Lock()` in `InMemorySecretLineageStore`.
- **Remaining Gap (Honest Trade-off):** `InMemorySecretLineageStore` currently holds encoded variant strings (not only one-way SHA-256 hashes) in memory for fast substring matching; `fingerprint_variants()` exists in `invariants.py` as groundwork if moving to exact hashed-token sliding windows. It also does not defend against **single-character-at-a-time** or **semantic/arithmetic** exfiltration channels.

---

## Gate 3 — Monotonic Atomic Taint Latching + Cedar Authorization

- **Existing Tools & Prior Art:** AWS **Cedar** / **Amazon Verified Permissions**, `Cerbos`, `OPA`, `Permit.io`
- **Common Weaknesses / Bypasses:**
  1. **Stateless RBAC/ABAC:** Traditional policy engines evaluate each call independently—they do not know that Turn 1 read untrusted data before Turn 2 requested `aws_secrets_get`.
  2. **TOCTOU taint-downgrade races:** Concurrent tool calls using naive read-modify-write can overwrite `TAINTED_UNTRUSTED` back to `CLEAN`.
  3. **Client-side policy fallthrough bugs:** Unmapped outcomes like `REQUIRE_APPROVAL` accidentally falling through to `ALLOW` (a real bug we found and fixed earlier in `agentcore_interceptor.py` and `policy_verified_perms.py`).
- **What AmberLock Implements Better:**
  - Formal **Cedar** policy (`policies/amberlock.cedar`) + strict schema (`policies/amberlock.cedarschema.json`) denying `READ_SECRET`, `EXFIL_SINK`, and `PRIV_ESCALATION` whenever `session_taint == "TAINTED_UNTRUSTED"`.
  - Monotonic one-way latch: `compute_next_taint_state()` never downgrades from `TAINTED_UNTRUSTED`.
  - Atomic concurrency protection: `ConditionExpression` in `store_dynamodb.py` (for AWS mode) and `threading.Lock()` in `store_memory.py` (verified under a **50-thread concurrent race test** in `tests/e2e/test_real_protocols.py`).
  - **Fail-closed on outage:** Crashing *any* of the 5 ports (`registry`, `taint_store`, `guardrail`, `policy_engine`, `aws_tools`) deterministically returns `DENY` (`FAIL_CLOSED_ERROR`, verified `5/5` in `BENCHMARKS.md`).

---

## Gate 3B — Dynamic `tools/list` Cloaking & HITL Step-Up

- **Existing Tools & Prior Art:** `Airlock`, `HumanLayer`, `Arcade.dev`, `Obot`, `Mintive`
- **Common Weaknesses / Bypasses:**
  1. **Client self-attestation footgun:** Trusting a caller-supplied boolean like `approved_by_human: true` lets a compromised agent approve its own sensitive action!
  2. **Reusable or unbound approvals:** Approval tokens not bound to exact `(session_id, tool_name, args_sha256)` can be replayed against different arguments (e.g., approved to read `public.csv`, replayed to read `payroll.csv`).
  3. **Static tool visibility:** Leaving dangerous tools visible in `tools/list` after session taint encourages prompt-injected agents to keep probing them.
- **What AmberLock Implements Better:**
  - **Server-side HMAC HITL authority:** `HitlApprovalAuthority` (`src/amberlock/domain/approvals.py`) issues short-lived (`ttl=300s`), **single-use**, **HMAC-SHA256**, **argument-bound** `approval_token` values via `POST /approvals/issue`.
  - Forged `approved_by_human: true` booleans are **explicitly rejected** (`taint-05` in `corpus.json` and `test_upgrade_1_hitl_step_up_on_tainted_read_private`).
  - Wrong-argument tokens and replayed tokens are both rejected.
  - **Dynamic `tools/list` cloaking:** Once a session latches to `TAINTED_UNTRUSTED`, `transport_stdio.py` dynamically strips `READ_SECRET`, `EXFIL_SINK`, and `PRIV_ESCALATION` tools from `tools/list` (verified over a **real OS-piped `amberlock stdio` subprocess** in `tests/e2e/test_real_protocols.py`).
- **Remaining Gap:** In local mode `HitlApprovalAuthority` stores active token digests in process memory; horizontally scaled deployments should share token state in DynamoDB/Redis with conditional delete.

---

## Summary Comparison Matrix

| Capability | Typical OSS Scanner / Wrapper | Cloud Guardrail Alone | Static IAM / Cedar Alone | **AmberLock** |
| :--- | :---: | :---: | :---: | :---: |
| Runtime `tools/call` hash pinning (`MCP-010`) | Partial (often static) | No | No | **Yes (constant-time)** |
| Day-zero poisoned tool registration block | Rare | No | No | **Yes (Unicode + Guardrail)** |
| S3 bucket regex + URL-decoded key traversal | Rare | No | Partial | **Yes** |
| 2-pass recursive de-obfuscation + zero-width fix | No | Bypassable | No | **Yes (local) + Bedrock (AWS mode)** |
| Outbound secret-lineage tracking (FIDES-light) | No | No | No | **Yes (raw/b64/hex/rev/half)** |
| Monotonic session taint latch + Cedar | No | No | No (stateless) | **Yes (lock + DDB conditional)** |
| Single-use HMAC argument-bound HITL token | Rare | No | No | **Yes (`approved_by_human` rejected)** |
| Dynamic `tools/list` cloaking over `stdio` | Rare | No | No | **Yes (verified via real subprocess)** |
| Replicable corpus + FPR + outage fail-closed CI | Rare | No | No | **Yes (`BENCHMARKS.md` + CI)** |
