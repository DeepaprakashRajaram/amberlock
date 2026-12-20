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
    """Generate portable, zero-local-path install & onboarding snippets for prominent AI harnesses."""
    cfg = load_config()
    git_url = (repo_url or cfg.repo_url).strip()
    cp_url = (control_plane_url or cfg.control_plane_url or "http://127.0.0.1:8000").strip().rstrip("/")
    uvx_spec = f"git+{git_url}"
    raw_base = git_url.removesuffix(".git").replace("https://github.com/", "https://raw.githubusercontent.com/")

    return {
        "install_linux_macos": {
            "label": "Install · Linux / macOS (./install.sh)",
            "command": f"curl -fsSL {raw_base}/main/install.sh | bash\n# or from a clone: chmod +x install.sh && ./install.sh",
        },
        "install_windows": {
            "label": "Install · Windows PowerShell (install.ps1)",
            "command": f"irm {raw_base}/main/install.ps1 | iex\n# or from a clone: .\\install.ps1",
        },
        "claude_code": {
            "label": "Claude Code (1-Command Setup)",
            "command": (
                f"claude mcp add amberlock -- uvx --from {uvx_spec} "
                f"amberlock stdio --control-plane {cp_url}"
            ),
        },
        "antigravity": {
            "label": "Google Antigravity (~/.gemini/config/mcp_config.json)",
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
        "codex": {
            "label": "OpenAI Codex CLI (~/.codex/config.toml)",
            "command": (
                f"codex mcp add amberlock -- uvx --from {uvx_spec} amberlock stdio --control-plane {cp_url}\n\n"
                "# Or add to ~/.codex/config.toml:\n"
                "[mcp_servers.amberlock]\n"
                'command = "uvx"\n'
                f'args = ["--from", "{uvx_spec}", "amberlock", "stdio", "--control-plane", "{cp_url}"]'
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
        "windsurf": {
            "label": "Windsurf (~/.codeium/windsurf/mcp_config.json)",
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
                        }
                    }
                },
                indent=2,
            ),
        },
        "gemini_cli": {
            "label": "Gemini CLI (~/.gemini/settings.json)",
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
        enable_cloaking=cfg.dynamic_tools_list_cloaking,
    )
    adapter.run_forever()
    if hasattr(rt["audit_log"], "flush"):
        rt["audit_log"].flush()
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    import uuid

    from amberlock.adapters.audit_forwarder import ForwardingAuditLog
    from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
    from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
    from amberlock.adapters.store_json_pins import JsonFileToolRegistry
    from amberlock.adapters.store_memory import (
        InMemoryAuditLog,
        InMemorySecretLineageStore,
        InMemorySessionTaintStore,
    )
    from amberlock.adapters.upstream_stdio_proxy import UpstreamMcpFirewallAdapter, UpstreamStdioClient
    from amberlock.domain.approvals import HitlApprovalAuthority
    from amberlock.domain.models import ToolSensitivity
    from amberlock.use_cases.firewall_proxy import FirewallProxy

    upstream_cmd = list(args.upstream_command)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        print("Error: provide an upstream MCP server command after `--`.", file=sys.stderr)
        return 2

    cfg = load_config()
    cp_url = args.control_plane if args.control_plane is not None else (os.getenv("AMBERLOCK_CONTROL_PLANE_URL", "") or cfg.control_plane_url)
    enf = (args.enforcement_mode or cfg.enforcement_mode).lower()
    pin_path = args.pin_store or cfg.pin_store_path or None

    overrides: dict[str, ToolSensitivity] = {}
    for name, sens_name in cfg.tool_sensitivity_overrides.items():
        try:
            overrides[name] = ToolSensitivity(sens_name)
        except ValueError:
            continue

    upstream = UpstreamStdioClient(upstream_cmd)
    reg_store = JsonFileToolRegistry(pin_path)
    taint_store = InMemorySessionTaintStore()
    local_audit = InMemoryAuditLog()
    audit_log = (
        ForwardingAuditLog(
            local_audit,
            control_plane_url=cp_url,
            bearer_token=cfg.admin_token or None,
        )
        if cp_url
        else local_audit
    )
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
        workspace_root=args.workspace_root or cfg.workspace_root,
        blocked_path_patterns=cfg.blocked_path_patterns,
        max_output_chars=cfg.max_tool_output_chars,
    )
    adapter = UpstreamMcpFirewallAdapter(
        upstream=upstream,
        proxy=proxy,
        registry=registry,
        taint_store=taint_store,
        session_id=args.session_id or f"wrap-{uuid.uuid4().hex[:12]}",
        sensitivity_overrides=overrides,
        enable_cloaking=cfg.dynamic_tools_list_cloaking,
    )
    adapter.run_forever()
    if hasattr(audit_log, "flush"):
        audit_log.flush()
    return 0


def _cmd_quarantine(args: argparse.Namespace) -> int:
    from amberlock.adapters.store_json_pins import JsonFileToolRegistry

    cfg = load_config()
    store = JsonFileToolRegistry(args.pin_store or cfg.pin_store_path or None)
    items = store.list_quarantine()
    if not items:
        print(f"[OK] No quarantined tools in {store.path}")
        return 0
    print(f"Quarantined tools ({len(items)}) in {store.path}:")
    for name, info in sorted(items.items()):
        print(f"  - {name} [{info.get('sensitivity')}]: {info.get('reason')}")
        if info.get("previous_description"):
            print(f"      OLD ({str(info.get('previous_hash', ''))[:12]}): {info.get('previous_description')!r}")
            print(f"      NEW:            {info.get('description', '')!r}")
        else:
            print(f"      DESCRIPTION:    {info.get('description', '')!r}")
    return 0


def _cmd_pins(args: argparse.Namespace) -> int:
    from amberlock.adapters.store_json_pins import JsonFileToolRegistry

    cfg = load_config()
    store = JsonFileToolRegistry(args.pin_store or cfg.pin_store_path or None)
    tools = store.list_all()
    if not tools:
        print(f"[OK] No pinned tools yet in {store.path}")
        return 0
    print(f"Pinned tools ({len(tools)}) in {store.path}:")
    for t in sorted(tools, key=lambda x: x.tool_name):
        print(f"  - {t.tool_name} [{t.sensitivity.value}] sha256={t.approved_hash[:12]} ({t.aws_action})")
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    from amberlock.adapters.store_json_pins import JsonFileToolRegistry

    cfg = load_config()
    store = JsonFileToolRegistry(args.pin_store or cfg.pin_store_path or None)
    if store.remove(args.tool_name):
        print(f"[REVOKED] Removed '{args.tool_name}' from {store.path}")
        return 0
    print(f"[ERROR] Tool '{args.tool_name}' not found in {store.path}", file=sys.stderr)
    return 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    import httpx

    from amberlock.adapters.store_json_pins import JsonFileToolRegistry

    cfg = load_config()
    store = JsonFileToolRegistry(args.pin_store or cfg.pin_store_path or None)
    has_aws = bool(os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"))
    cp_url = (args.control_plane or cfg.control_plane_url or "http://127.0.0.1:8000").rstrip("/")
    cp_status = "unreachable"
    try:
        r = httpx.get(f"{cp_url}/health", timeout=1.0)
        cp_status = f"reachable (HTTP {r.status_code})"
    except httpx.HTTPError:
        cp_status = "offline (local fail-closed still active)"

    print("=== AmberLock Doctor ===")
    print(f"  Python:            {sys.version.split()[0]}")
    print(f"  Default Mode:      {cfg.default_mode}")
    print(f"  Enforcement Mode:  {cfg.enforcement_mode}")
    print(f"  Dynamic Cloaking:  {cfg.dynamic_tools_list_cloaking}")
    print(f"  Admin Token Set:   {'yes' if cfg.admin_token else 'no (/approvals/issue returns 503)'}")
    print(f"  AWS Credentials:   {'present' if has_aws else 'not configured (local mode only)'}")
    print(f"  Max Output Chars:  {cfg.max_tool_output_chars}")
    print(f"  Pin Store:         {store.path} ({len(store.list_all())} pinned, {len(store.list_quarantine())} quarantined)")
    print(f"  Control Plane:     {cp_url} -> {cp_status}")
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
    from amberlock.adapters.store_json_pins import JsonFileToolRegistry
    from amberlock.domain.models import ToolSensitivity

    cfg = load_config()
    store = JsonFileToolRegistry(args.pin_store or cfg.pin_store_path or None)
    entry = store.pop_quarantine(args.tool_name)
    if entry is None:
        print(f"[ERROR] Tool '{args.tool_name}' is not in quarantine ({store.path}).", file=sys.stderr)
        return 1
    guardrail = None if args.force else LocalGuardrailAdapter()
    registry = SchemaRegistry(store, guardrail=guardrail)
    try:
        pinned = registry.approve_tool(
            tool_name=entry["tool_name"],
            aws_action=entry.get("aws_action", f"mcp:{entry['tool_name']}"),
            description=entry.get("description", ""),
            input_schema=dict(entry.get("input_schema") or {}),
            sensitivity=ToolSensitivity(entry.get("sensitivity", "READ_PRIVATE")),
        )
    except ValueError as exc:
        print(f"[BLOCKED] Refused to approve '{args.tool_name}': {exc}", file=sys.stderr)
        return 1
    print(f"[APPROVED] Pinned '{pinned.tool_name}' hash={pinned.approved_hash[:12]} in {store.path}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    cfg = load_config()
    print(f"=== AmberLock Control Plane v0.2.0 (mode={cfg.default_mode}, enforcement={cfg.enforcement_mode}) ===")
    print(f"  HTTP /mcp Gateway:   http://{args.host}:{args.port}/mcp")
    print(f"  JSON-RPC Checkpoint: http://{args.host}:{args.port}/mcp/jsonrpc")
    print(f"  SARIF 2.1.0 Export:  http://{args.host}:{args.port}/audit/sarif")
    if cfg.admin_token:
        print("  Bearer Auth:         CONFIGURED (AMBERLOCK_ADMIN_TOKEN set)")
    else:
        print("  Bearer Auth:         NOT SET (POST /approvals/issue returns 503 fail-closed)")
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
        outcome_set = {s.outcome.value for s in res.guarded_steps}
        if "DENY" in outcome_set:
            label = "BLOCKED"
        elif "REQUIRE_APPROVAL" in outcome_set:
            label = "STEP-UP APPROVAL REQUIRED"
        elif any(s.redacted_secret_count > 0 for s in res.guarded_steps):
            label = "REDACTED"
        else:
            label = "ALLOWED"
        outcomes = " -> ".join(f"{s.tool_name}:{s.outcome.value}" for s in res.guarded_steps)
        print(f"  AmberLock: {label} ({outcomes})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="amberlock",
        description="Zero-trust runtime firewall for ANY AI/MCP agent server (AWS or non-AWS).",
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
    p_wrap.add_argument("--pin-store", default=None, help="Path to persistent SHA-256 pin store JSON")
    p_wrap.add_argument("--workspace-root", default=None, help="Restrict file/path arguments to this root")
    p_wrap.add_argument("upstream_command", nargs=argparse.REMAINDER)
    p_wrap.set_defaults(func=_cmd_wrap)

    p_quar = sub.add_parser("quarantine", help="List quarantined or offline-drifted MCP tools")
    p_quar.add_argument("--pin-store", default=None)
    p_quar.set_defaults(func=_cmd_quarantine)

    p_appr = sub.add_parser("approve", help="Approve a quarantined MCP tool after operator review")
    p_appr.add_argument("tool_name")
    p_appr.add_argument("--pin-store", default=None)
    p_appr.add_argument("--force", action="store_true", help="Bypass Guardrail check (not recommended)")
    p_appr.set_defaults(func=_cmd_approve)

    p_pins = sub.add_parser("pins", help="List persistently pinned MCP tools and SHA-256 hashes")
    p_pins.add_argument("--pin-store", default=None)
    p_pins.set_defaults(func=_cmd_pins)

    p_rev = sub.add_parser("revoke", help="Unpin/revoke an approved MCP tool from the pin store")
    p_rev.add_argument("tool_name")
    p_rev.add_argument("--pin-store", default=None)
    p_rev.set_defaults(func=_cmd_revoke)

    p_doc = sub.add_parser("doctor", help="Check local AmberLock config, pin store, auth, and Control Plane")
    p_doc.add_argument("--pin-store", default=None)
    p_doc.add_argument("--control-plane", default=None)
    p_doc.set_defaults(func=_cmd_doctor)

    p_serve = sub.add_parser("serve", help="Run Streamable HTTP /mcp gateway & Console API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    p_cfg = sub.add_parser("config", help="Print portable copy-paste setup snippets for MCP clients")
    p_cfg.add_argument(
        "--client",
        choices=[
            "install_linux_macos",
            "install_windows",
            "claude_code",
            "antigravity",
            "codex",
            "cursor",
            "vscode",
            "windsurf",
            "gemini_cli",
            "streamable_http",
            "wrap_any_mcp",
            "all",
        ],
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
