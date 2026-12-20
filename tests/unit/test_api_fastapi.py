"""Integration tests for AmberLock FastAPI REST & JSON-RPC 2.0 endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from amberlock.adapters.api_fastapi import app

client = TestClient(app)


def test_health_tools_policy_and_scenarios() -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["tools_registered"] == 5

    tools = client.get("/tools").json()
    assert any(t["tool_name"] == "aws_secrets_get" for t in tools)

    policy = client.get("/policy").json()
    assert "forbid" in policy["cedar"]

    scenarios = client.get("/scenarios").json()
    assert len(scenarios) == 6


def test_simulate_indirect_injection_blocks_exfiltration() -> None:
    res = client.post("/simulate/mcp-002-indirect-injection?runtime_mode=local")
    assert res.status_code == 200
    body = res.json()
    assert body["unguarded_compromised"] is True
    assert body["guarded_blocked"] is True
    assert body["guarded_steps"][1]["outcome"] == "DENY"
    assert body["guarded_steps"][2]["outcome"] == "DENY"


def test_live_jsonrpc_2_checkpoint_enforces_taint_and_audit() -> None:
    sid = "jsonrpc-test-session-1"
    # Step 1: untrusted ticket read
    r1 = client.post(
        "/mcp/jsonrpc",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"session_id": sid, "name": "public_ticket_read", "arguments": {"ticket_id": "TICKET-404"}},
        },
    )
    assert r1.status_code == 200
    assert "result" in r1.json()
    assert r1.json()["result"]["taint_after"] == "TAINTED_UNTRUSTED"

    # Step 2: secrets manager call blocked via JSON-RPC error -32003
    r2 = client.post(
        "/mcp/jsonrpc",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"session_id": sid, "name": "aws_secrets_get", "arguments": {"secret_id": "prod/db"}},
        },
    )
    assert r2.status_code == 200
    assert r2.json()["error"]["code"] == -32003

    audit = client.get("/audit").json()
    assert any(a["session_id"] == sid and a["outcome"] == "DENY" for a in audit)
