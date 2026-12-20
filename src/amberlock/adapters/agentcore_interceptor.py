"""Amazon Bedrock AgentCore Gateway Lambda REQUEST Interceptor adapter."""

from __future__ import annotations

from typing import Any

from amberlock.domain.models import DecisionOutcome, McpCallRequest
from amberlock.use_cases.firewall_proxy import FirewallProxy


def handle_agentcore_request(event: dict[str, Any], proxy: FirewallProxy) -> dict[str, Any]:
    """Enforces AmberLock inside an AgentCore Gateway REQUEST interceptor Lambda."""
    mcp_data = event.get("mcp") or {}
    gw_req = mcp_data.get("gatewayRequest") or {}
    headers = dict(gw_req.get("headers") or {})
    body = dict(gw_req.get("body") or {})

    method = str(body.get("method", ""))
    if method != "tools/call":
        return {
            "interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayRequest": {"headers": headers, "body": body}},
        }

    params = body.get("params") or {}
    session_id = (
        headers.get("X-Mcp-Session-Id")
        or headers.get("x-mcp-session-id")
        or headers.get("Mcp-Session-Id")
        or headers.get("mcp-session-id")
        or "agentcore-default-session"
    )
    agent_id = headers.get("X-Agent-Id") or headers.get("x-agent-id") or "agentcore-client"

    call = McpCallRequest(
        session_id=str(session_id),
        agent_id=str(agent_id),
        tool_name=str(params.get("name", "")),
        arguments=dict(params.get("arguments") or {}),
        approval_token=params.get("approval_token")
        or headers.get("X-AmberLock-Approval-Token")
        or headers.get("x-amberlock-approval-token"),
        approved_by_human=bool(params.get("approved_by_human", False)),
    )
    verdict = proxy.handle_call(call)

    if verdict.outcome in {DecisionOutcome.DENY, DecisionOutcome.REQUIRE_APPROVAL}:
        error_code = -32004 if verdict.outcome == DecisionOutcome.REQUIRE_APPROVAL else -32003
        return {
            "interceptorOutputVersion": "1.0",
            "mcp": {
                "transformedGatewayResponse": {
                    "statusCode": 403,
                    "headers": {
                        "Content-Type": "application/json",
                        "X-AmberLock-Decision": verdict.outcome.value,
                        "X-AmberLock-Gate": verdict.gate.value,
                    },
                    "body": {
                        "jsonrpc": "2.0",
                        "id": body.get("id", 1),
                        "error": {
                            "code": error_code,
                            "message": f"[AmberLock {verdict.outcome.value}] {verdict.reason}",
                            "data": {
                                "outcome": verdict.outcome.value,
                                "gate": verdict.gate.value,
                                "taint_state": verdict.taint_after.value,
                            },
                        },
                    },
                }
            },
        }

    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {
            "transformedGatewayRequest": {
                "headers": {
                    **headers,
                    "X-AmberLock-Decision": "ALLOW",
                    "X-AmberLock-Taint": verdict.taint_after.value,
                },
                "body": body,
            }
        },
    }


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint reusing the exact same Hexagonal runtime builder."""
    from amberlock.adapters.api_fastapi import _build_runtime

    rt = _build_runtime()
    return handle_agentcore_request(event, rt["proxy"])
