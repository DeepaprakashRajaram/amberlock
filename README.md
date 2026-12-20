# AmberLock — Zero-Trust AWS Firewall for AI/MCP Agents

**AmberLock** is a lightweight **local CLI proxy (`stdio`)** paired with a **centralized Web Control Plane** (`Streamable HTTP` + Next.js Red Noir Console) that protects **AWS service MCP tools** (`secretsmanager:GetSecretValue`, `s3:GetObject`, `s3:PutObject`, `iam:CreateAccessKey`) from prompt injection, encoded secret exfiltration, and silent tool rug pulls.

Every tool call passes through **6 fail-closed security gates**:
1. **Gate 1 — Schema Integrity (`MCP-010`):** Constant-time `hmac.compare_digest` SHA-256 verification against DynamoDB (`AmberLock_Tools`).
2. **Gate 1B — Argument Scoping:** Restricts `aws_s3_put_object` to allowlisted prefixes in `amberlock.yaml` (`internal-*`, `company-safe-*`).
3. **Gate 2A — Guardrails + De-Obfuscation (`MCP-001` / `MCP-002`):** **Amazon Bedrock Guardrails (`ApplyGuardrail`)** + Base64/URL/Hex decoding blocks prompt overrides and redacts leaked `AKIA...` keys and PII inline.
4. **Gate 2B — Secret-Lineage Tracking (*FIDES*-light):** Blocks raw, Base64, Hex, URL, and reversed copies of fetched secrets inside outbound writes — even on `CLEAN` sessions.
5. **Gate 3 — Monotonic Taint Latch + Cedar Policy:** **Amazon DynamoDB** (`AmberLock_Taint`) latches `TAINTED_UNTRUSTED` atomically; **Amazon Verified Permissions (`Cedar`)** hard-denies `EXFIL_SINK` and `MUTATE_PRIVILEGED` actions.
6. **Gate 3B — HITL Step-Up & Dynamic `tools/list` Cloaking:** Hides forbidden tools from tainted sessions and returns `REQUIRE_APPROVAL` (`-32004`) on `READ_PRIVATE` instead of bricking developer workflows.

See [SUBMISSION.md](SUBMISSION.md) (hackathon overview & submission doc), [ARCHITECTURE.md](ARCHITECTURE.md), [COMPETITIVE_TEARDOWN.md](COMPETITIVE_TEARDOWN.md), and [GLOSSARY.md](GLOSSARY.md).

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

### 2. Attach to Claude Code, Cursor, or VS Code (1 Command — No Hardcoded Paths)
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
