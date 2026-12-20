# AmberLock — Zero-Trust AWS Firewall for AI/MCP Agents

**Track:** AWS Winter Hacks · **Repo:** https://github.com/DeepaprakashRajaram/amberlock · **Demo Video:** *(insert YouTube URL under 3:00)*

## The Problem
AI coding and ops agents now connect directly to cloud APIs via the **Model Context Protocol (MCP)**—calling `secretsmanager:GetSecretValue`, `s3:GetObject`, `s3:PutObject`, and `iam:CreateAccessKey` autonomously. Existing defenses fail in three real ways:
1. **Static scanners miss runtime mutations (`MCP-010` rug pulls):** A tool vetted at install time can silently alter its description or schema mid-session, or embed invisible zero-width Unicode instructions.
2. **Stateless IAM / Cedar cannot track cross-turn taint (`MCP-002`):** Reading an untrusted support ticket on Turn 1 gives an attacker an indirect prompt-injection channel to steal secrets on Turn 2 using valid IAM permissions.
3. **Naive guardrails and self-attested approvals are bypassable:** Double-Base64/Hex/URL/ROT13 payloads bypass single-pass classifiers, literal DLP misses encoded/split secrets, and trusting a client boolean (`approved_by_human: true`) lets a compromised agent approve its own sensitive calls.

## Our Solution: AmberLock
AmberLock is a lightweight **local CLI proxy (`amberlock stdio`)** paired with a **centralized Web Control Plane** (FastAPI `Streamable HTTP /mcp` gateway + Next.js Red Noir Console). Every MCP tool call passes through **6 fail-closed gates**:
1. **Schema Integrity + Day-Zero Pinning (`GATE_1_SCHEMA_INTEGRITY`):** Constant-time `hmac.compare_digest` SHA-256 verification on every call; rejects unregistered tools and blocks invisible Unicode or Guardrail-flagged descriptions *before* pinning.
2. **Argument-Level S3 Scoping (`GATE_1B_ARGUMENT_SCOPING`):** Validates S3 bucket naming regex, enforces prefix allowlists (`internal-*`, `company-safe-*`), and URL-decodes keys to block `..`, `\`, `\x00`, and `\n` traversal.
3. **Guardrails + 2-Pass De-Obfuscation (`GATE_2_GUARDRAIL_INPUT`):** Normalizes NFKC/zero-width characters (`ensure_ascii=False` in JSON serialization), recursively decodes URL → HTML/code comments → Base64 → Hex (plus ROT13 override checks), redacts leaked `AKIA`/`ASIA` keys and emails inline, and plugs into **Amazon Bedrock Guardrails (`ApplyGuardrail`)** in AWS mode.
4. **FIDES-Light Secret-Lineage Blocking (`GATE_2B_SECRET_LINEAGE`):** Tracks raw, reversed, Base64, Hex, URL-encoded, and split-half variants of Secrets Manager outputs per session and blocks outbound `EXFIL_SINK` leaks—even on a `CLEAN` session.
5. **Monotonic Atomic Taint Latch + Cedar (`GATE_3_CEDAR_TAINT_POLICY`):** Latches `TAINTED_UNTRUSTED` one-way (conditional write in **Amazon DynamoDB**; `threading.Lock()` locally) and enforces formal **Cedar** policies via **Amazon Verified Permissions** in AWS mode.
6. **Single-Use HMAC HITL + Dynamic `tools/list` Cloaking (`GATE_3B_HITL_APPROVAL`):** Rejects untrusted client `approved_by_human` booleans and requires server-issued, single-use, TTL, HMAC-SHA256, argument-bound `approval_token` values (`POST /approvals/issue`). Over real `stdio`, tainted sessions dynamically strip high-risk tools from `tools/list`.

## Verified Results & Honest Scope
All numbers below are **100% evaluator-replicable** in CI and locally via `python -m pytest -v` and `python scripts/run_eval.py` (see [`BENCHMARKS.md`](BENCHMARKS.md) and [`results/eval_report.json`](results/eval_report.json)):
- **Pytest Suite:** `25/25` passing — including a real OS-piped `amberlock stdio` subprocess, live Uvicorn HTTP Control Plane ingest, 50-thread concurrent taint race test, and day-zero poisoned registration block.
- **Attack Corpus Recall:** `40/40 (100.0%)` across prompt injection, obfuscation (including a real `json.dumps` `ensure_ascii` zero-width bypass caught and fixed by our own benchmark!), rug pulls, S3 traversal, taint chains, and FIDES lineage.
- **Benign Control Pass Rate:** `8/8` (`0.0%` false-positive rate — Web3 hex `txHash` and SHA-256 digests allowed cleanly).
- **Fail-Closed Outage Rate:** `5/5` simulated dependency crashes return `DENY` (`FAIL_CLOSED_ERROR`).
- **Local Overhead (`n=1000`):** `p50=0.095 ms · p95=0.177 ms · p99=0.236 ms`.
- **Known Limits Logged:** Novel keyword-free semantic paraphrases (`known-gap-01`) require live Bedrock Guardrails. Current CI/benchmark numbers run on **local deterministic mirrors** (AWS credentials are not yet activated on this machine); `infra/bootstrap_aws.py` and `scripts/smoke_test_aws.py` are committed to generate live AWS proof (`results/aws_live_proof.json`) against real DynamoDB, Verified Permissions, and Bedrock Guardrails.

## Try It in 30 Seconds
```bash
git clone https://github.com/DeepaprakashRajaram/amberlock.git
cd amberlock
python -m venv .venv
python -m pip install -e ".[dev]"
python -m pytest -v
python scripts/run_eval.py
```
