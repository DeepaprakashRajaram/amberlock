# AmberLock — YouTube Demo Script (< 3 Minutes)

> **Target Runtime:** 2:35 – 2:50 (strictly under 3:00)  
> **Recording Setup:** 1080p screen capture, 1 terminal (dark theme, font size 16px) + browser at `http://localhost:3000` (Red Noir Console) + GitHub repo open on `BENCHMARKS.md`.

---

## 0:00 – 0:25 | Hook: Why AI Agents Leak AWS Secrets
- **Visual:** Terminal + brief slide or `README.md` architecture summary.
- **Narration:**  
  *"AI agents with MCP can now call AWS Secrets Manager, S3, and IAM directly. One poisoned support ticket or rug-pulled tool description can trick an agent into exfiltrating production keys using completely valid IAM permissions. Meet **AmberLock** — a zero-trust, fail-closed AWS firewall built as a lightweight `stdio` proxy plus a centralized Web Control Plane."*

---

## 0:25 – 0:55 | Live Attack Simulator (Red Noir Console)
- **Visual:** Browser on `http://localhost:3000` → Attack Simulator tab. Run `MCP-002` (Indirect Injection → Secrets Exfil) and `FIDES` Base64 secret-lineage exfil.
- **Narration:**  
  *"Every call passes through six fail-closed gates. Here in our Red Noir Control Plane, Turn 1 reads an untrusted ticket—AmberLock flags the injection and atomically latches the session to `TAINTED_UNTRUSTED`. Turn 2 tries to call `aws_secrets_get` and dump it to S3—blocked instantly by Cedar policy. Even on a **clean** session, if an agent fetches a secret and tries to Base64-encode it into an S3 write, our FIDES-light secret-lineage tracker catches and blocks the leak."*

---

## 0:55 – 1:25 | Real Proof: Forged HITL Boolean vs. Single-Use HMAC Token
- **Visual:** Terminal running `.\.venv\Scripts\pytest.exe tests/unit/test_v2_upgrades.py tests/e2e/test_real_protocols.py -v` (or live JSON-RPC 2.0 tester showing `REQUIRE_APPROVAL` `-32004`).
- **Narration:**  
  *"Most MCP proxies let clients self-attest `approved_by_human: true`—a huge footgun. AmberLock rejects forged booleans outright and requires a server-issued, single-use, HMAC-SHA256 token bound to the exact tool and arguments. And over a real OS-piped `amberlock stdio` subprocess, once a session is tainted, dangerous tools are dynamically cloaked out of `tools/list` so the agent can't even see them."*

---

## 1:25 – 1:55 | Replicable Benchmarks & Real Bug Caught
- **Visual:** Terminal running `.\.venv\Scripts\python.exe scripts\run_eval.py`, then scroll `BENCHMARKS.md` on GitHub showing `40/40`, `8/8`, `0.0%` FPR, `5/5` fail-closed outage, `0.095 ms` p50, and `known-gap-01`.
- **Narration:**  
  *"Evaluators don't have to take our word for it. Running `scripts/run_eval.py` reproduces our entire 49-case red-team corpus in seconds: **40 out of 40 attacks blocked**, **8 out of 8 benign controls allowed** including Web3 hashes and SHA-256 digests with **zero false positives**, **5 out of 5 dependency outages failing closed**, and sub-millisecond local overhead. Best of all, this benchmark caught a real zero-width Unicode bypass caused by Python's `json.dumps` escaping—now fixed with `ensure_ascii=False`."*

---

## 1:55 – 2:30 | AWS Integration & Honest Disclosure
- **Visual:** Open `policies/amberlock.cedar`, `src/amberlock/adapters/store_dynamodb.py`, `infra/bootstrap_aws.py`, and `scripts/smoke_test_aws.py`.
- **Narration:**  
  *"To be completely transparent: these CI numbers run on our local deterministic mirrors because AWS credits aren't active in this demo environment yet. Every AWS adapter is implemented and ready—atomic DynamoDB conditional taint latching, Amazon Verified Permissions with formal Cedar policies, and Amazon Bedrock Guardrails for semantic paraphrase attacks like `known-gap-01`. Running `infra/bootstrap_aws.py` and `scripts/smoke_test_aws.py` provisions all three and writes live AWS evidence to `results/aws_live_proof.json`."*

---

## 2:30 – 2:45 | Close & 1-Command Setup
- **Visual:** GitHub repo (`https://github.com/DeepaprakashRajaram/amberlock`) with green Actions CI badge + 1-command `uvx` snippet.
- **Narration:**  
  *"AmberLock drops into Claude Code, Cursor, or VS Code in one command with zero hardcoded paths—and every test, benchmark, and SARIF export is open-source and CI-verified. Check out the repo below and try `amberlock demo` yourself. Thanks for watching!"*
