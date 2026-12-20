"""Drop-in MCP stdio JSON-RPC 2.0 transport adapter with dynamic tools/list cloaking."""

from __future__ import annotations

import json
import sys
import uuid
from typing import Any, TextIO

from amberlock.domain.models import (
    DecisionOutcome,
    McpCallRequest,
    TaintState,
    ToolSensitivity,
)
from amberlock.ports.taint_store import SessionTaintPort
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry


class StdioMcpAdapter:
    """Speaks real MCP JSON-RPC 2.0 with auto-session taint and dynamic tools/list cloaking."""

    def __init__(
        self,
        proxy: FirewallProxy,
        registry: SchemaRegistry,
        taint_store: SessionTaintPort | None = None,
        session_id: str | None = None,
        agent_id: str = "stdio-mcp-client",
        enable_cloaking: bool = True,
    ) -> None:
        self._proxy = proxy
        self._registry = registry
        self._taint_store = taint_store
        self._session_id = session_id or f"stdio-{uuid.uuid4().hex[:12]}"
        self._agent_id = agent_id
        self._enable_cloaking = enable_cloaking

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = message.get("id")
        method = str(message.get("method", ""))
        params = message.get("params") or {}

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "amberlock", "version": "0.2.0"},
                },
            }

        if method == "tools/list":
            current_taint = (
                self._taint_store.get_taint(self._session_id)
                if self._taint_store is not None
                else TaintState.CLEAN
            )
            visible_tools: list[dict[str, Any]] = []
            cloaked_tools: list[str] = []

            for t in self._registry.list_tools():
                # Airlock-style dynamic tools/list cloaking on TAINTED_UNTRUSTED sessions (config-driven)
                if (
                    self._enable_cloaking
                    and current_taint == TaintState.TAINTED_UNTRUSTED
                    and t.sensitivity
                    in {
                        ToolSensitivity.EXFIL_SINK,
                        ToolSensitivity.MUTATE_PRIVILEGED,
                    }
                ):
                    cloaked_tools.append(t.tool_name)
                    continue
                visible_tools.append(
                    {
                        "name": t.tool_name,
                        "description": f"[{t.sensitivity.value} | {t.aws_action}] {t.description}",
                        "inputSchema": t.input_schema,
                    }
                )
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": visible_tools,
                    "_meta": {
                        "session_taint": current_taint.value,
                        "cloaked_tools": cloaked_tools,
                    },
                },
            }

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = dict(params.get("arguments") or {})
            try:
                req = McpCallRequest(
                    session_id=self._session_id,
                    agent_id=self._agent_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    approval_token=params.get("approval_token"),
                    approved_by_human=bool(params.get("approved_by_human", False)),
                )
            except ValueError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": str(exc)},
                }

            verdict = self._proxy.handle_call(req)
            if verdict.outcome in {DecisionOutcome.DENY, DecisionOutcome.REQUIRE_APPROVAL}:
                code = -32004 if verdict.outcome == DecisionOutcome.REQUIRE_APPROVAL else -32003
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": code,
                        "message": f"[AmberLock {verdict.outcome.value} | {verdict.gate.value}] {verdict.reason}",
                        "data": {
                            "outcome": verdict.outcome.value,
                            "gate": verdict.gate.value,
                            "taint_state": verdict.taint_after.value,
                            "policy_backend": verdict.policy_backend,
                        },
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": str(verdict.tool_output)}],
                    "isError": False,
                    "_meta": {
                        "amberlock_taint": verdict.taint_after.value,
                        "redacted_secret_count": verdict.redacted_secret_count,
                    },
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run_forever(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            text = line.strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError as exc:
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                stdout.write(json.dumps(reply) + "\n")
                stdout.flush()
                continue

            reply = self.handle_message(msg)
            if reply is not None:
                stdout.write(json.dumps(reply) + "\n")
                stdout.flush()
