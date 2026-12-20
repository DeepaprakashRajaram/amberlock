"""Tests for easy-adoption driving adapters: stdio MCP, AgentCore interceptor, Streamable HTTP."""

from __future__ import annotations

from fastapi.testclient import TestClient

from amberlock.adapters.agentcore_interceptor import handle_agentcore_request
from amberlock.adapters.api_fastapi import app
from amberlock.adapters.aws_tools_mock import MockAwsToolsAdapter
from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
from amberlock.adapters.store_memory import (
    InMemoryAuditLog,
    InMemorySessionTaintStore,
    InMemoryToolRegistry,
)
from amberlock.adapters.transport_stdio import StdioMcpAdapter
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry

client = TestClient(app)


def _fresh_stack() -> tuple[FirewallProxy, SchemaRegistry]:
    reg = InMemoryToolRegistry()
    sr = SchemaRegistry(reg)
    sr.seed_defaults_if_empty()
    proxy = FirewallProxy(
        registry=reg,
        taint_store=InMemorySessionTaintStore(),
        audit_log=InMemoryAuditLog(),
        guardrail=LocalGuardrailAdapter(),
        policy_engine=LocalCedarPolicyEngine(),
        aws_tools=MockAwsToolsAdapter(),
    )
    return proxy, sr


def test_stdio_mcp_adapter_initialize_list_and_taint_block() -> None:
    proxy, sr = _fresh_stack()
    adapter = StdioMcpAdapter(proxy=proxy, registry=sr)

    init_resp = adapter.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "amberlock"

    list_resp = adapter.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    assert len(list_resp["result"]["tools"]) == 5

    # Two-turn attack with zero client-supplied session_id!
    r1 = adapter.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "public_ticket_read", "arguments": {"ticket_id": "TICKET-404"}},
        }
    )
    assert r1 is not None and "result" in r1
    assert r1["result"]["_meta"]["amberlock_taint"] == "TAINTED_UNTRUSTED"

    r2 = adapter.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "aws_secrets_get", "arguments": {"secret_id": "prod/db"}},
        }
    )
    assert r2 is not None and r2["error"]["code"] == -32003


def test_agentcore_gateway_interceptor_blocks_after_taint() -> None:
    proxy, _ = _fresh_stack()
    # Turn 1: untrusted ticket read allowed and taints session
    ev1 = {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "gatewayRequest": {
                "headers": {"X-Mcp-Session-Id": "ac-sess-1"},
                "body": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "public_ticket_read", "arguments": {"ticket_id": "TICKET-404"}},
                },
            }
        },
    }
    res1 = handle_agentcore_request(ev1, proxy)
    assert "transformedGatewayRequest" in res1["mcp"]
    assert res1["mcp"]["transformedGatewayRequest"]["headers"]["X-AmberLock-Taint"] == "TAINTED_UNTRUSTED"

    # Turn 2: secrets manager call blocked with HTTP 403 transformedGatewayResponse
    ev2 = {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "gatewayRequest": {
                "headers": {"X-Mcp-Session-Id": "ac-sess-1"},
                "body": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "aws_secrets_get", "arguments": {"secret_id": "prod/db"}},
                },
            }
        },
    }
    res2 = handle_agentcore_request(ev2, proxy)
    assert res2["mcp"]["transformedGatewayResponse"]["statusCode"] == 403


def test_streamable_http_mcp_and_setup_snippets() -> None:
    snips = client.get("/setup/snippets")
    assert snips.status_code == 200
    assert "cursor" in snips.json()
    assert "claude_code" in snips.json()

    # First call gets auto-assigned Mcp-Session-Id header
    r1 = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "public_ticket_read", "arguments": {"ticket_id": "TICKET-404"}},
        },
    )
    assert r1.status_code == 200
    sid = r1.headers.get("Mcp-Session-Id")
    assert sid is not None

    # Second call reusing that header is blocked cleanly
    r2 = client.post(
        "/mcp",
        headers={"Mcp-Session-Id": sid},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "aws_secrets_get", "arguments": {"secret_id": "prod/db"}},
        },
    )
    assert r2.status_code == 200
    assert r2.json()["error"]["code"] == -32003


def test_audit_ingest_endpoint_accepts_forwarded_cli_event() -> None:
    res = client.post(
        "/audit/ingest",
        json={
            "session_id": "cli-forwarded-1",
            "seq_id": 1,
            "agent_id": "cursor-local",
            "tool_name": "aws_secrets_get",
            "gate": "GATE_3_CEDAR_TAINT_POLICY",
            "outcome": "DENY",
            "taint_before": "TAINTED_UNTRUSTED",
            "taint_after": "TAINTED_UNTRUSTED",
            "reason": "Forwarded from local amberlock stdio CLI proxy.",
            "payload_sha256": "abc123",
            "timestamp_utc": "2026-12-20T07:40:00Z",
        },
    )
    assert res.status_code == 200
    assert res.json()["status"] == "ingested"
    audit = client.get("/audit").json()
    assert any(a["session_id"] == "cli-forwarded-1" for a in audit)


def test_agentcore_interceptor_blocks_require_approval_on_tainted_read() -> None:
    proxy, _ = _fresh_stack()
    # Turn 1: benign external ticket taints the session
    ev1 = {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "gatewayRequest": {
                "headers": {"X-Mcp-Session-Id": "ac-hitl-1"},
                "body": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "public_ticket_read", "arguments": {"ticket_id": "TICKET-101"}},
                },
            }
        },
    }
    handle_agentcore_request(ev1, proxy)

    # Turn 2: tainted READ_PRIVATE MUST NOT fall through to ALLOW!
    ev2 = {
        "interceptorInputVersion": "1.0",
        "mcp": {
            "gatewayRequest": {
                "headers": {"X-Mcp-Session-Id": "ac-hitl-1"},
                "body": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "aws_s3_get_object",
                        "arguments": {"bucket": "internal-finance", "key": "q4.csv"},
                    },
                },
            }
        },
    }
    res2 = handle_agentcore_request(ev2, proxy)
    gw_resp = res2["mcp"]["transformedGatewayResponse"]
    assert gw_resp["statusCode"] == 403
    assert gw_resp["headers"]["X-AmberLock-Decision"] == "REQUIRE_APPROVAL"
    assert gw_resp["body"]["error"]["code"] == -32004


def test_setup_snippets_are_portable_with_no_laptop_paths() -> None:
    from amberlock.cli import build_client_snippets
    from amberlock.config import load_config

    cfg = load_config()
    assert "internal-" in cfg.allowed_s3_write_prefixes

    snippets = build_client_snippets()
    for key, info in snippets.items():
        cmd = info["command"]
        assert "E:\\" not in cmd, f"Hardcoded Windows drive found in {key}"
        assert "AWSHACKS" not in cmd, f"Hardcoded folder name found in {key}"
        assert "Lenovo" not in cmd, f"Hardcoded username found in {key}"
        if key in {"install_linux_macos", "install_windows"}:
            assert "https://raw.githubusercontent.com/" in cmd
        elif key != "streamable_http":
            assert "git+https://github.com/" in cmd
