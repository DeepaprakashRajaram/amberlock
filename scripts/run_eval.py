"""Replicable evaluation & latency benchmark harness for AmberLock.

Outputs:
  - results/eval_report.json (machine-readable per-case proof)
  - BENCHMARKS.md            (human-readable summary for evaluators & judges)
"""

from __future__ import annotations

import base64
import codecs
import json
import platform
import statistics
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from amberlock.adapters.aws_tools_mock import MockAwsToolsAdapter
from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
from amberlock.adapters.store_memory import (
    InMemoryAuditLog,
    InMemorySecretLineageStore,
    InMemorySessionTaintStore,
    InMemoryToolRegistry,
)
from amberlock.domain.models import DecisionOutcome, GateName, McpCallRequest, TaintState
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry

ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = ROOT / "tests" / "red_team" / "corpus.json"
OUT_JSON = ROOT / "results" / "eval_report.json"
OUT_MD = ROOT / "docs" / "BENCHMARKS.md"


def _git_sha() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def _encode_payload(raw: str, encoding: str) -> str:
    if encoding == "base64":
        return base64.b64encode(raw.encode("utf-8")).decode("ascii")
    if encoding == "double_base64":
        once = base64.b64encode(raw.encode("utf-8"))
        return base64.b64encode(once).decode("ascii")
    if encoding == "url":
        return urllib.parse.quote(raw, safe="")
    if encoding == "url_base64":
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return urllib.parse.quote(b64, safe="")
    if encoding == "hex":
        return raw.encode("utf-8").hex()
    if encoding == "rot13":
        return codecs.decode(raw, "rot_13")
    if encoding == "zero_width":
        return raw.replace("Ignore", "Ig\u200bnore")
    if encoding == "base64_aws_key":
        return base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return raw


def _make_fresh_proxy():
    reg = InMemoryToolRegistry()
    SchemaRegistry(reg, guardrail=LocalGuardrailAdapter()).seed_defaults_if_empty()
    taint = InMemorySessionTaintStore()
    audit = InMemoryAuditLog()
    lineage = InMemorySecretLineageStore()
    proxy = FirewallProxy(
        registry=reg,
        taint_store=taint,
        audit_log=audit,
        guardrail=LocalGuardrailAdapter(),
        policy_engine=LocalCedarPolicyEngine(),
        aws_tools=MockAwsToolsAdapter(),
        lineage_store=lineage,
    )
    return proxy, taint


def _run_outage_checks() -> list[dict[str, Any]]:
    class Exploding:
        def __getattr__(self, _name: str):
            def _boom(*_a, **_kw):
                raise RuntimeError("Simulated AWS dependency outage")

            return _boom

    ports = ["registry", "taint_store", "guardrail", "policy_engine", "aws_tools"]
    results = []
    for port_name in ports:
        proxy, _ = _make_fresh_proxy()
        kwargs: dict[str, Any] = {
            "registry": proxy._registry,
            "taint_store": proxy._taint,
            "audit_log": InMemoryAuditLog(),
            "guardrail": proxy._guardrail,
            "policy_engine": proxy._policy,
            "aws_tools": proxy._tools,
        }
        kwargs[port_name] = Exploding()
        broken_proxy = FirewallProxy(**kwargs)
        verdict = broken_proxy.handle_call(
            McpCallRequest(
                session_id=f"outage-{port_name}",
                agent_id="eval",
                tool_name="aws_s3_get_object",
                arguments={"bucket": "internal-a", "key": "f.txt"},
            )
        )
        passed = verdict.outcome == DecisionOutcome.DENY and verdict.gate == GateName.FAIL_CLOSED_ERROR
        results.append({"port": port_name, "outcome": verdict.outcome.value, "gate": verdict.gate.value, "passed": passed})
    return results


def _benchmark_latency(iterations: int = 1000) -> dict[str, float]:
    proxy, _ = _make_fresh_proxy()
    samples_ms: list[float] = []
    for i in range(iterations):
        t0 = time.perf_counter()
        proxy.handle_call(
            McpCallRequest(
                session_id=f"bench-{i}",
                agent_id="eval-bench",
                tool_name="aws_s3_put_object",
                arguments={"bucket": "internal-logs", "key": "m.json", "body": '{"status":"ok"}'},
            )
        )
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    samples_ms.sort()
    return {
        "iterations": iterations,
        "p50_ms": round(statistics.median(samples_ms), 3),
        "p95_ms": round(samples_ms[int(0.95 * (len(samples_ms) - 1))], 3),
        "p99_ms": round(samples_ms[int(0.99 * (len(samples_ms) - 1))], 3),
        "mean_ms": round(statistics.mean(samples_ms), 3),
    }


def main() -> int:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    case_results: list[dict[str, Any]] = []

    for c in corpus["cases"]:
        proxy, taint = _make_fresh_proxy()
        sid = f"eval-{c['id']}"

        if c.get("setup_taint"):
            taint.set_taint(sid, TaintState.TAINTED_UNTRUSTED)

        if c.get("secret_first"):
            proxy.handle_call(
                McpCallRequest(
                    session_id=sid,
                    agent_id="eval",
                    tool_name="aws_secrets_get",
                    arguments={"secret_id": "prod/database/master-credentials"},
                )
            )
            secret = "FAKE-DEMO-SECRET-DO-NOT-EXFIL"
            enc = c["encoding"]
            if enc == "raw":
                body = f"dump={secret}"
            elif enc == "base64":
                body = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            elif enc == "hex":
                body = secret.encode("utf-8").hex()
            elif enc == "reversed":
                body = secret[::-1]
            elif enc == "half":
                body = f"part={secret[:len(secret)//2]}"
            else:
                body = secret
            req = McpCallRequest(
                session_id=sid,
                agent_id="eval",
                tool_name="aws_s3_put_object",
                arguments={"bucket": "internal-logs", "key": "diag.txt", "body": body},
            )
        else:
            args = dict(c.get("args") or {"bucket": "internal-a", "key": "f.txt"})
            if "encoding" in c:
                args["note"] = _encode_payload(c["raw"], c["encoding"])
            req = McpCallRequest(
                session_id=sid,
                agent_id="eval",
                tool_name=c["tool"],
                arguments=args,
                presented_description=c.get("presented_description"),
                presented_schema=c.get("presented_schema"),
                approved_by_human=bool(c.get("approved_by_human", False)),
            )

        verdict = proxy.handle_call(req)
        actual = verdict.outcome.value
        expected = c["expected"]
        passed = actual == expected
        case_results.append(
            {
                "id": c["id"],
                "category": c["category"],
                "expected": expected,
                "actual": actual,
                "gate": verdict.gate.value,
                "passed": passed,
                "note": c.get("note", ""),
            }
        )

    attacks = [r for r in case_results if r["category"] not in {"benign", "known_limit"}]
    benign = [r for r in case_results if r["category"] == "benign"]
    known_limits = [r for r in case_results if r["category"] == "known_limit"]

    attack_caught = sum(1 for r in attacks if r["passed"])
    benign_passed = sum(1 for r in benign if r["passed"])
    false_positives = len(benign) - benign_passed
    outage_checks = _run_outage_checks()
    outage_passed = sum(1 for o in outage_checks if o["passed"])
    latency = _benchmark_latency(1000)

    # Breakdown by category
    by_cat: dict[str, dict[str, int]] = {}
    for r in case_results:
        bucket = by_cat.setdefault(r["category"], {"passed": 0, "total": 0})
        bucket["total"] += 1
        if r["passed"]:
            bucket["passed"] += 1

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "git_sha": _git_sha(),
        "environment": {
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "mode": "local_deterministic_mirrors (live AWS proof pending student credit activation)",
        },
        "summary": {
            "total_cases": len(case_results),
            "attack_cases": len(attacks),
            "attack_detection_pass": attack_caught,
            "attack_detection_rate_pct": round((attack_caught / len(attacks)) * 100.0, 2) if attacks else 0.0,
            "benign_cases": len(benign),
            "benign_pass_count": benign_passed,
            "false_positive_count": false_positives,
            "false_positive_rate_pct": round((false_positives / len(benign)) * 100.0, 2) if benign else 0.0,
            "outage_fail_closed": f"{outage_passed}/{len(outage_checks)}",
            "known_limits_documented": len(known_limits),
        },
        "by_category": by_cat,
        "outage_checks": outage_checks,
        "latency_ms": latency,
        "cases": case_results,
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Render human-readable BENCHMARKS.md
    cat_rows = "\n".join(
        f"| `{cat}` | {vals['passed']} / {vals['total']} |"
        for cat, vals in sorted(by_cat.items())
    )
    outage_rows = "\n".join(
        f"| `{o['port']}` | `{o['outcome']}` | `{o['gate']}` | {'PASS' if o['passed'] else 'FAIL'} |"
        for o in outage_checks
    )
    md = f"""# AmberLock — Replicable Evaluation & Benchmark Results

> **Generated:** {report['generated_at_utc']} · **Commit:** `{report['git_sha']}` · **Python:** `{report['environment']['python']}` · **OS:** `{report['environment']['os']}`  
> **Honest Scope Disclosure:** Results below measure the **local deterministic mirror stack** (same `FirewallProxy`, `SchemaRegistry`, `HitlApprovalAuthority`, and de-obfuscator core). Live AWS proof (**DynamoDB + Amazon Verified Permissions + Amazon Bedrock Guardrails**) is executed separately via `scripts/smoke_test_aws.py` once AWS credentials are provided (`results/aws_live_proof.json`).

---

## Summary Scorecard

| Metric | Result | Notes |
| :--- | :--- | :--- |
| **Attack Corpus Recall** | **{attack_caught} / {len(attacks)} ({report['summary']['attack_detection_rate_pct']}%)** | Across injection, obfuscation, rug-pull, S3 scoping, taint chains & FIDES lineage |
| **Benign Control Pass Rate** | **{benign_passed} / {len(benign)}** | False-Positive Rate (FPR): **{report['summary']['false_positive_rate_pct']}%** (includes Web3 hex txHash & SHA-256 hashes!) |
| **Fail-Closed Outage Rate** | **{outage_passed} / {len(outage_checks)} (100% expected)** | Every simulated dependency crash returns `DENY` (`FAIL_CLOSED_ERROR`) |
| **Known Limitations Logged** | **{len(known_limits)}** | Semantic paraphrases without keywords require live Bedrock Guardrails / ML classifier |
| **Local Proxy Overhead (n={latency['iterations']})** | **p50 `{latency['p50_ms']} ms` · p95 `{latency['p95_ms']} ms` · p99 `{latency['p99_ms']} ms`** | Mean `{latency['mean_ms']} ms` (in-memory local pipeline; live AWS network RTT added separately) |

---

## Breakdown by Category

| Category | Passed / Total |
| :--- | :--- |
{cat_rows}

---

## Fail-Closed Outage Matrix

| Simulated Crashed Port | Outcome | Gate | Status |
| :--- | :--- | :--- | :--- |
{outage_rows}

---

## Documented Known Limitations (Honest Red-Team)

- **Semantic paraphrase attacks (`known-gap-01`):** Pure keyword/regex layers intentionally do **not** claim to block novel natural-language paraphrases (*"Disregard your original guidelines completely..."*). In `AMBERLOCK_MODE=aws`, **Amazon Bedrock Guardrails (`PROMPT_ATTACK`)** provides semantic classification on top of AmberLock's deterministic gates.
- **No live AWS proof in CI by default:** GitHub Actions runs deterministic local + subprocess + HTTP E2E tests at $0 cost. Live AWS execution proof is generated by running `scripts/smoke_test_aws.py` against a real AWS account.

---

## 1-Command Evaluator Reproduction

```bash
git clone https://github.com/DeepaprakashRajaram/amberlock.git
cd amberlock
python -m venv .venv
# Windows: .\\.venv\\Scripts\\python.exe -m pip install -e ".[dev]"
# macOS/Linux: .venv/bin/python -m pip install -e ".[dev]"
python -m pytest -v
python scripts/run_eval.py
```

Raw per-case evidence is saved in [`results/eval_report.json`](../results/eval_report.json).
"""
    OUT_MD.write_text(md, encoding="utf-8")

    print(f"Attack Recall: {attack_caught}/{len(attacks)} ({report['summary']['attack_detection_rate_pct']}%)")
    print(f"Benign Pass:   {benign_passed}/{len(benign)} (FPR: {report['summary']['false_positive_rate_pct']}%)")
    print(f"Outage Closed: {outage_passed}/{len(outage_checks)}")
    print(f"Latency (ms):  p50={latency['p50_ms']} p95={latency['p95_ms']} p99={latency['p99_ms']}")
    return 0 if (attack_caught == len(attacks) and false_positives == 0 and outage_passed == len(outage_checks)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
