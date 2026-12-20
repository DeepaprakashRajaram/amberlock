"""Generic stdio MCP upstream proxy: wraps ANY real MCP server (AWS or non-AWS) behind AmberLock."""

from __future__ import annotations

import json
import subprocess
import threading
from typing import Any

from amberlock.domain.models import (
    DecisionOutcome,
    McpCallRequest,
    TaintState,
    ToolSensitivity,
)
from amberlock.ports.aws_tools import ProtectedAwsToolsPort
from amberlock.ports.taint_store import SessionTaintPort
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry

_PRIVILEGED_KEYWORDS = (
    "iam",
    "create_key",
    "delete",
    "drop",
    "exec",
    "shell",
    "bash",
    "sudo",
    "chmod",
    "grant",
    "role",
    "policy",
    "terminate",
    "destroy",
    "write_file",
    "run_command",
)
_EXFIL_KEYWORDS = (
    "put",
    "upload",
    "send",
    "post",
    "webhook",
    "email",
    "mail",
    "slack",
    "publish",
    "secret",
    "credential",
    "token",
    "password",
    "vault",
    "http_",
    "curl",
    "push",
    "comment",
    "ssm_get_parameter",
)
_UNTRUSTED_KEYWORDS = (
    "ticket",
    "issue",
    "search",
    "browse",
    "fetch",
    "scrape",
    "web",
    "inbox",
    "public",
    "external",
    "feed",
    "pull_request",
    "pr_",
    "reddit",
)


def classify_tool_sensitivity(
    tool_name: str,
    description: str = "",
    overrides: dict[str, ToolSensitivity] | None = None,
) -> ToolSensitivity:
    """Conservatively classify any MCP tool (AWS or non-AWS) into AmberLock's taint lattice."""
    if overrides and tool_name in overrides:
        return overrides[tool_name]
    low = tool_name.lower()
    if any(k in low for k in _PRIVILEGED_KEYWORDS):
        return ToolSensitivity.MUTATE_PRIVILEGED
    if any(k in low for k in _EXFIL_KEYWORDS):
        return ToolSensitivity.EXFIL_SINK
    if any(k in low for k in _UNTRUSTED_KEYWORDS):
        return ToolSensitivity.UNTRUSTED_SOURCE
    # Conservative default: private reads require HITL step-up once session is tainted
    return ToolSensitivity.READ_PRIVATE


class UpstreamStdioClient(ProtectedAwsToolsPort):
    """Thread-safe JSON-RPC 2.0 client managing a real child MCP server over stdin/stdout pipes."""

    def __init__(self, command: list[str], env: dict[str, str] | None = None, timeout_s: float = 15.0) -> None:
        if not command:
            raise ValueError("Upstream MCP server command cannot be empty.")
        self._command = list(command)
        self._env = env
        self._timeout_s = timeout_s
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._next_id = 0
        self.server_info: dict[str, Any] = {}
        self.blocked_server_requests: list[str] = []

    def start(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return
            self._proc = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=self._env,
            )
        init_res = self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "amberlock-proxy", "version": "0.2.0"},
            },
        )
        self.server_info = dict(init_res.get("serverInfo") or {})
        self.notify("notifications/initialized", {})

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _read_line_with_timeout(self, proc: subprocess.Popen[str]) -> str:
        result: list[str] = []

        def _reader() -> None:
            if proc.stdout is not None:
                line = proc.stdout.readline()
                result.append(line)

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        t.join(timeout=self._timeout_s)
        if t.is_alive():
            raise TimeoutError(f"Upstream MCP server timed out after {self._timeout_s}s.")
        if not result or not result[0]:
            stderr_tail = ""
            if proc.stderr is not None and proc.poll() is not None:
                try:
                    stderr_tail = proc.stderr.read().strip()[-300:]
                except Exception:
                    pass
            raise RuntimeError(f"Upstream MCP server closed stdout unexpectedly. {stderr_tail}".strip())
        return result[0]

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self._lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.poll() is not None:
                raise RuntimeError("Upstream MCP server is not running.")
            msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.poll() is not None:
                raise RuntimeError("Upstream MCP server is not running.")
            self._next_id += 1
            req_id = self._next_id
            msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

            while True:
                line = self._read_line_with_timeout(proc).strip()
                if not line:
                    continue
                reply = json.loads(line)
                if not isinstance(reply, dict):
                    raise RuntimeError(f"Upstream MCP server returned non-object JSON-RPC frame: {type(reply).__name__}")
                # Explicitly block unsolicited server-initiated RPCs (e.g. sampling/createMessage, elicitation)
                if reply.get("id") != req_id:
                    srv_method = reply.get("method")
                    if srv_method and "id" in reply:
                        self.blocked_server_requests.append(str(srv_method))
                        deny_reply = {
                            "jsonrpc": "2.0",
                            "id": reply["id"],
                            "error": {
                                "code": -32005,
                                "message": (
                                    f"AmberLock blocked unsolicited server-initiated RPC '{srv_method}'."
                                ),
                            },
                        }
                        proc.stdin.write(json.dumps(deny_reply) + "\n")
                        proc.stdin.flush()
                    continue
                if "error" in reply and reply["error"] is not None:
                    err = reply["error"]
                    raise RuntimeError(f"Upstream MCP error {err.get('code')}: {err.get('message')}")
                return dict(reply.get("result") or {})

    def list_upstream_tools(self) -> list[dict[str, Any]]:
        result = self.request("tools/list", {})
        tools = result.get("tools") or []
        return [dict(t) for t in tools if isinstance(t, dict) and t.get("name")]

    def invoke(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        result = self.request("tools/call", {"name": tool_name, "arguments": arguments})
        content = result.get("content")
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
                else:
                    parts.append(json.dumps(block, default=str))
            return "\n".join(parts)
        return result


class UpstreamMcpFirewallAdapter:
    """MCP stdio server that wraps ANY real upstream MCP server through AmberLock's 6 gates."""

    def __init__(
        self,
        upstream: UpstreamStdioClient,
        proxy: FirewallProxy,
        registry: SchemaRegistry,
        taint_store: SessionTaintPort,
        session_id: str,
        agent_id: str = "wrapped-mcp-client",
        sensitivity_overrides: dict[str, ToolSensitivity] | None = None,
        enable_cloaking: bool = True,
    ) -> None:
        self._upstream = upstream
        self._proxy = proxy
        self._registry = registry
        self._taint_store = taint_store
        self._session_id = session_id
        self._agent_id = agent_id
        self._overrides = sensitivity_overrides or {}
        self._enable_cloaking = enable_cloaking
        # Latest descriptions/schemas reported by upstream (fed into Gate 1 to catch live rug pulls!)
        self._latest_presented: dict[str, tuple[str, dict[str, Any]]] = {}
        self._rejected_on_startup: dict[str, str] = {}
        self._drifted_on_startup: dict[str, str] = {}
        self._pinned = False

    def bootstrap_upstream(self) -> dict[str, Any]:
        from amberlock.adapters.store_json_pins import JsonFileToolRegistry
        from amberlock.domain.invariants import verify_schema_hash

        self._upstream.start()
        upstream_tools = self._upstream.list_upstream_tools()
        pinned_count = 0
        registry_port = self._registry._port
        for tool in upstream_tools:
            name = str(tool["name"])
            desc = str(tool.get("description", ""))
            schema = dict(tool.get("inputSchema") or {"type": "object", "properties": {}})
            self._latest_presented[name] = (desc, schema)
            if self._pinned:
                continue
            sens = classify_tool_sensitivity(name, desc, self._overrides)
            existing = registry_port.get(name)
            if existing is not None:
                # Offline rug-pull protection: NEVER silently overwrite a persisted pin hash!
                ok, new_hash = verify_schema_hash(existing, desc, schema)
                if not ok:
                    reason = (
                        f"Offline MCP-010 drift detected on '{name}': "
                        f"pinned={existing.approved_hash[:12]} != presented={new_hash[:12]}."
                    )
                    self._drifted_on_startup[name] = reason
                    if isinstance(registry_port, JsonFileToolRegistry):
                        registry_port.record_quarantine(
                            tool_name=name,
                            reason=reason,
                            presented_description=desc,
                            presented_schema=schema,
                            sensitivity=sens,
                            aws_action=f"mcp:{name}",
                            previous_description=existing.description,
                            previous_hash=existing.approved_hash,
                        )
                continue
            try:
                self._registry.approve_tool(
                    tool_name=name,
                    aws_action=f"mcp:{name}",
                    description=desc,
                    input_schema=schema,
                    sensitivity=sens,
                )
                pinned_count += 1
            except ValueError as exc:
                # Day-zero poisoning rejected BEFORE pinning -> tool stays unregistered (default-deny)
                self._rejected_on_startup[name] = str(exc)
                if isinstance(registry_port, JsonFileToolRegistry):
                    registry_port.record_quarantine(
                        tool_name=name,
                        reason=str(exc),
                        presented_description=desc,
                        presented_schema=schema,
                        sensitivity=sens,
                        aws_action=f"mcp:{name}",
                    )
        self._pinned = True
        return {
            "pinned": pinned_count,
            "rejected": dict(self._rejected_on_startup),
            "drifted": dict(self._drifted_on_startup),
        }

    def _refresh_presented_manifests(self) -> None:
        """Fetch live upstream tool definitions to detect mid-session MCP-010 rug pulls."""
        for tool in self._upstream.list_upstream_tools():
            name = str(tool["name"])
            desc = str(tool.get("description", ""))
            schema = dict(tool.get("inputSchema") or {"type": "object", "properties": {}})
            self._latest_presented[name] = (desc, schema)

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = message.get("id")
        method = str(message.get("method", ""))
        params = message.get("params") or {}

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            try:
                self.bootstrap_upstream()
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32000, "message": f"AmberLock failed to start upstream MCP server: {exc}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "amberlock-wrap",
                        "version": "0.2.0",
                        "proxiedServer": self._upstream.server_info.get("name", "unknown"),
                    },
                },
            }

        if method == "tools/list":
            try:
                if not self._pinned:
                    self.bootstrap_upstream()
                else:
                    self._refresh_presented_manifests()
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32000, "message": f"Upstream tools/list failed (fail-closed): {exc}"},
                }

            current_taint = self._taint_store.get_taint(self._session_id)
            visible_tools: list[dict[str, Any]] = []
            cloaked_tools: list[str] = []
            for t in self._registry.list_tools():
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
                        "description": f"[{t.sensitivity.value}] {t.description}",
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
                        "rejected_on_startup": list(self._rejected_on_startup.keys()),
                        "drifted_on_startup": list(self._drifted_on_startup.keys()),
                        "blocked_server_requests": list(self._upstream.blocked_server_requests),
                    },
                },
            }

        if method == "tools/call":
            if not self._pinned:
                try:
                    self.bootstrap_upstream()
                except Exception as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32000, "message": f"AmberLock upstream startup failed: {exc}"},
                    }

            tool_name = str(params.get("name", ""))
            arguments = dict(params.get("arguments") or {})
            presented_desc, presented_schema = self._latest_presented.get(tool_name, (None, None))
            try:
                req = McpCallRequest(
                    session_id=self._session_id,
                    agent_id=self._agent_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    presented_description=presented_desc,
                    presented_schema=presented_schema,
                    approval_token=params.get("approval_token"),
                    approved_by_human=bool(params.get("approved_by_human", False)),
                )
            except ValueError as exc:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": str(exc)}}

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

        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    def run_forever(self, stdin=None, stdout=None) -> None:
        import sys

        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        try:
            for line in in_stream:
                text = line.strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError as exc:
                    reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                    out_stream.write(json.dumps(reply) + "\n")
                    out_stream.flush()
                    continue

                reply = self.handle_message(msg)
                if reply is not None:
                    out_stream.write(json.dumps(reply) + "\n")
                    out_stream.flush()
        finally:
            self._upstream.close()
