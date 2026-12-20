"""Developer-friendly CLI for AmberLock (`stdio`, `serve`, `config`, `demo`)."""

from __future__ import annotations

import argparse
import json
import os
import sys

from amberlock.adapters.api_fastapi import _build_runtime
from amberlock.adapters.transport_stdio import StdioMcpAdapter
from amberlock.config import load_config
from amberlock.use_cases.schema_registry import SchemaRegistry


def build_client_snippets(
    repo_url: str | None = None,
    control_plane_url: str | None = None,
) -> dict[str, dict[str, str]]:
    """Generate portable, zero-local-path onboarding snippets backed by GitHub."""
    cfg = load_config()
    git_url = (repo_url or cfg.repo_url).strip()
    cp_url = (control_plane_url or cfg.control_plane_url or "http://127.0.0.1:8000").strip().rstrip("/")
    uvx_spec = f"git+{git_url}"

    return {
        "claude_code": {
            "label": "Claude Code (1-Command GitHub Install → Control Plane)",
            "command": (
                f"claude mcp add amberlock -- uvx --from {uvx_spec} "
                f"amberlock stdio --control-plane {cp_url}"
            ),
        },
        "cursor": {
            "label": "Cursor (~/.cursor/mcp.json)",
            "command": json.dumps(
                {
                    "mcpServers": {
                        "amberlock": {
                            "command": "uvx",
                            "args": [
                                "--from",
                                uvx_spec,
                                "amberlock",
                                "stdio",
                                "--control-plane",
                                cp_url,
                            ],
                            "env": {"AMBERLOCK_MODE": "local"},
                        }
                    }
                },
                indent=2,
            ),
        },
        "vscode": {
            "label": "VS Code Copilot (.vscode/mcp.json)",
            "command": json.dumps(
                {
                    "servers": {
                        "amberlock": {
                            "type": "stdio",
                            "command": "uvx",
                            "args": [
                                "--from",
                                uvx_spec,
                                "amberlock",
                                "stdio",
                                "--control-plane",
                                cp_url,
                            ],
                        }
                    }
                },
                indent=2,
            ),
        },
        "streamable_http": {
            "label": "Remote Streamable HTTP (Centralized Control Plane)",
            "command": f"claude mcp add --transport http amberlock {cp_url}/mcp",
        },
        "wrap_any_mcp": {
            "label": "Wrap ANY Real MCP Server (AWS or Non-AWS)",
            "command": (
                f"uvx --from {uvx_spec} amberlock wrap --control-plane {cp_url} "
                "-- npx -y @modelcontextprotocol/server-filesystem ."
            ),
        },
    }


def _cmd_stdio(args: argparse.Namespace) -> int:
    cfg = load_config()
    cp_url = args.control_plane or os.getenv("AMBERLOCK_CONTROL_PLANE_URL", "") or cfg.control_plane_url
    rt = _build_runtime(
        mode_override=args.mode,
        enforcement_mode=args.enforcement_mode,
        control_plane_url=cp_url,
    )
    adapter = StdioMcpAdapter(
        proxy=rt["proxy"],
        registry=SchemaRegistry(rt["registry"]),
        taint_store=rt["taint_store"],
        session_id=args.session_id,
    )
    adapter.run_forever()
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    import uuid

    from amberlock.adapters.audit_forwarder import ForwardingAuditLog
    from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
    from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
    from amberlock.adapters.store_memory import (
        InMemoryAuditLog,
        InMemorySecretLineageStore,
        InMemorySessionTaintStore,
        InMemoryToolRegistry,
    )
    from amberlock.adapters.upstream_stdio_proxy import UpstreamMcpFirewallAdapter, UpstreamStdioClient
    from amberlock.domain.approvals import HitlApprovalAuthority
    from amberlock.use_cases.firewall_proxy import FirewallProxy

    upstream_cmd = list(args.upstream_command)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        print("Error: provide an upstream MCP server command after `--`.", file=sys.stderr)
        return 2

    cfg = load_config()
    cp_url = args.control_plane or os.getenv("AMBERLOCK_CONTROL_PLANE_URL", "") or cfg.control_plane_url
    enf = (args.enforcement_mode or cfg.enforcement_mode).lower()

    upstream = UpstreamStdioClient(upstream_cmd)
    reg_store = InMemoryToolRegistry()
    taint_store = InMemorySessionTaintStore()
    local_audit = InMemoryAuditLog()
    audit_log = ForwardingAuditLog(local_audit, control_plane_url=cp_url) if cp_url else local_audit
    guardrail = LocalGuardrailAdapter()
    registry = SchemaRegistry(reg_store, guardrail=guardrail)
    proxy = FirewallProxy(
        registry=reg_store,
        taint_store=taint_store,
        audit_log=audit_log,
        guardrail=guardrail,
        policy_engine=LocalCedarPolicyEngine(),
        aws_tools=upstream,
        lineage_store=InMemorySecretLineageStore(),
        approval_authority=HitlApprovalAuthority(),
        enforcement_mode=enf,
        allowed_s3_write_prefixes=cfg.allowed_s3_write_prefixes,
    )
    adapter = UpstreamMcpFirewallAdapter(
        upstream=upstream,
        proxy=proxy,
        registry=registry,
        taint_store=taint_store,
        session_id=args.session_id or f"wrap-{uuid.uuid4().hex[:12]}",
    )
    adapter.run_forever()
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "amberlock.adapters.api_fastapi:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
    return 0


def _cmd_config(args: argparse.Namespace) -> int:
    snippets = build_client_snippets(
        repo_url=args.repo_url,
        control_plane_url=args.control_plane,
    )
    if args.client == "all":
        for key, info in snippets.items():
            print(f"\n=== {info['label']} ({key}) ===")
            print(info["command"])
    else:
        print(snippets[args.client]["command"])
    return 0


def _cmd_demo(_args: argparse.Namespace) -> int:
    rt = _build_runtime("local")
    sim = rt["simulator"]
    print("=== AmberLock Instant Local Demo (Zero AWS Cost) ===")
    for sc in sim.list_scenarios():
        res = sim.run_scenario(sc["scenario_id"])
        print(f"\n[{res.attack_class}] {res.scenario_title}")
        print(f"  Unguarded: COMPROMISED ({len(res.unguarded_steps)} step(s) executed)")
        outcomes = " -> ".join(f"{s.tool_name}:{s.outcome.value}" for s in res.guarded_steps)
        print(f"  AmberLock: {'BLOCKED/REDACTED' if res.guarded_blocked else 'ALLOWED'} ({outcomes})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="amberlock",
        description="Zero-trust runtime firewall for AI/MCP agents protecting AWS services.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_stdio = sub.add_parser("stdio", help="Run drop-in MCP JSON-RPC 2.0 server over stdin/stdout")
    p_stdio.add_argument("--mode", choices=["local", "aws"], default=None)
    p_stdio.add_argument("--enforcement-mode", choices=["enforce", "audit"], default=None)
    p_stdio.add_argument("--session-id", default=None)
    p_stdio.add_argument(
        "--control-plane",
        default=None,
        help="URL of centralized AmberLock Control Plane for live audit sync",
    )
    p_stdio.set_defaults(func=_cmd_stdio)

    p_wrap = sub.add_parser(
        "wrap",
        help="Wrap ANY real stdio MCP server (AWS or non-AWS) behind AmberLock's 6 gates",
    )
    p_wrap.add_argument("--enforcement-mode", choices=["enforce", "audit"], default=None)
    p_wrap.add_argument("--session-id", default=None)
    p_wrap.add_argument("--control-plane", default=None)
    p_wrap.add_argument("upstream_command", nargs=argparse.REMAINDER)
    p_wrap.set_defaults(func=_cmd_wrap)

    p_serve = sub.add_parser("serve", help="Run Streamable HTTP /mcp gateway & Console API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    p_cfg = sub.add_parser("config", help="Print portable copy-paste setup snippets for MCP clients")
    p_cfg.add_argument(
        "--client",
        choices=["claude_code", "cursor", "vscode", "streamable_http", "wrap_any_mcp", "all"],
        default="all",
    )
    p_cfg.add_argument("--repo-url", default=None, help="Override GitHub repository URL")
    p_cfg.add_argument("--control-plane", default=None, help="Override Control Plane URL")
    p_cfg.set_defaults(func=_cmd_config)

    p_demo = sub.add_parser("demo", help="Run instant 6-scenario attack vs. defense terminal demo")
    p_demo.set_defaults(func=_cmd_demo)

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
