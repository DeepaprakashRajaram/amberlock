"""FastAPI driving adapter: REST Control Plane + Streamable HTTP /mcp + JSON-RPC 2.0 proxy."""

from __future__ import annotations

import hmac
import os
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from amberlock.adapters.audit_forwarder import ForwardingAuditLog
from amberlock.adapters.aws_tools_boto3 import LiveBoto3AwsToolsAdapter
from amberlock.adapters.aws_tools_mock import MockAwsToolsAdapter
from amberlock.adapters.guardrail_bedrock import BedrockGuardrailAdapter
from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
from amberlock.adapters.policy_verified_perms import VerifiedPermissionsPolicyEngine
from amberlock.adapters.store_dynamodb import (
    DynamoDBAuditLog,
    DynamoDBSessionTaintStore,
    DynamoDBToolRegistry,
)
from amberlock.adapters.store_memory import (
    InMemoryAuditLog,
    InMemorySecretLineageStore,
    InMemorySessionTaintStore,
    InMemoryToolRegistry,
)
from amberlock.config import load_config
from amberlock.domain.approvals import HitlApprovalAuthority
from amberlock.domain.models import AuditRecord, DecisionOutcome, GateName, McpCallRequest, TaintState
from amberlock.ports.audit_log import AuditLogPort
from amberlock.ports.registry import ToolRegistryPort
from amberlock.use_cases.attack_simulator import SCENARIOS, AttackSimulator
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parents[3]
CEDAR_POLICY_PATH = ROOT_DIR / "policies" / "amberlock.cedar"

# Shared local runtime so tool registry, taint latch, lineage, and audit trail persist across API calls
_LOCAL_REGISTRY = InMemoryToolRegistry()
_LOCAL_TAINT = InMemorySessionTaintStore()
_LOCAL_AUDIT = InMemoryAuditLog()
_LOCAL_LINEAGE = InMemorySecretLineageStore()
_APPROVAL_AUTHORITY = HitlApprovalAuthority()
SchemaRegistry(_LOCAL_REGISTRY, guardrail=LocalGuardrailAdapter()).seed_defaults_if_empty()


def _get_registry(mode: str | None = None) -> ToolRegistryPort:
    cfg = load_config()
    selected = (mode or cfg.default_mode).lower()
    if selected == "aws":
        region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
        registry = DynamoDBToolRegistry(os.getenv("AMBERLOCK_DDB_TOOLS_TABLE", "AmberLock_Tools"), region)
        SchemaRegistry(registry).seed_defaults_if_empty()
        return registry
    return _LOCAL_REGISTRY


def _get_audit_log(mode: str | None = None) -> AuditLogPort:
    cfg = load_config()
    selected = (mode or cfg.default_mode).lower()
    if selected == "aws":
        region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
        return DynamoDBAuditLog(os.getenv("AMBERLOCK_DDB_AUDIT_TABLE", "AmberLock_Audit"), region)
    return _LOCAL_AUDIT


def _build_runtime(
    mode_override: str | None = None,
    enforcement_mode: str | None = None,
    control_plane_url: str | None = None,
) -> dict[str, Any]:
    cfg = load_config()
    mode = (mode_override or cfg.default_mode).lower()
    enf = (enforcement_mode or cfg.enforcement_mode).lower()
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    use_live_tools = os.getenv("AMBERLOCK_LIVE_AWS_TOOLS", "false").lower() == "true"
    aws_tools = LiveBoto3AwsToolsAdapter(region) if (mode == "aws" and use_live_tools) else MockAwsToolsAdapter()

    if mode == "aws":
        registry: ToolRegistryPort = DynamoDBToolRegistry(
            os.getenv("AMBERLOCK_DDB_TOOLS_TABLE", "AmberLock_Tools"), region
        )
        taint_store = DynamoDBSessionTaintStore(
            os.getenv("AMBERLOCK_DDB_TAINT_TABLE", "AmberLock_Taint"), region
        )
        audit_log: AuditLogPort = DynamoDBAuditLog(
            os.getenv("AMBERLOCK_DDB_AUDIT_TABLE", "AmberLock_Audit"), region
        )
        guardrail = BedrockGuardrailAdapter(
            guardrail_id=os.getenv("AMBERLOCK_GUARDRAIL_ID", ""),
            guardrail_version=os.getenv("AMBERLOCK_GUARDRAIL_VERSION", "DRAFT"),
            region_name=region,
        )
        policy_engine = VerifiedPermissionsPolicyEngine(
            policy_store_id=os.getenv("AMBERLOCK_AVP_POLICY_STORE_ID", ""),
            region_name=region,
        )
        SchemaRegistry(registry).seed_defaults_if_empty()
    else:
        registry = _LOCAL_REGISTRY
        taint_store = _LOCAL_TAINT
        audit_log = _LOCAL_AUDIT
        guardrail = LocalGuardrailAdapter()
        policy_engine = LocalCedarPolicyEngine()

    effective_audit: AuditLogPort = (
        ForwardingAuditLog(
            audit_log,
            control_plane_url=control_plane_url,
            bearer_token=cfg.admin_token or None,
        )
        if control_plane_url
        else audit_log
    )

    proxy = FirewallProxy(
        registry=registry,
        taint_store=taint_store,
        audit_log=effective_audit,
        guardrail=guardrail,
        policy_engine=policy_engine,
        aws_tools=aws_tools,
        lineage_store=_LOCAL_LINEAGE,
        approval_authority=_APPROVAL_AUTHORITY,
        enforcement_mode=enf,
        allowed_s3_write_prefixes=cfg.allowed_s3_write_prefixes,
        workspace_root=cfg.workspace_root,
        blocked_path_patterns=cfg.blocked_path_patterns,
        max_output_chars=cfg.max_tool_output_chars,
    )
    simulator = AttackSimulator(proxy, MockAwsToolsAdapter(), runtime_mode=mode)
    return {
        "mode": mode,
        "registry": registry,
        "taint_store": taint_store,
        "audit_log": effective_audit,
        "proxy": proxy,
        "simulator": simulator,
    }


def _cors_origins() -> list[str]:
    raw = os.getenv("AMBERLOCK_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    return [o.strip() for o in raw.split(",") if o.strip()]


app = FastAPI(title="AmberLock Zero-Trust AWS Firewall", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict[str, Any]:
    cfg = load_config()
    has_aws = bool(os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"))
    has_avp = bool(os.getenv("AMBERLOCK_AVP_POLICY_STORE_ID"))
    has_gr = bool(os.getenv("AMBERLOCK_GUARDRAIL_ID"))
    return {
        "status": "ok",
        "version": "0.2.0",
        "configured_mode": cfg.default_mode,
        "enforcement_mode": cfg.enforcement_mode,
        "aws_credentials_present": has_aws,
        "verified_permissions_configured": has_avp,
        "bedrock_guardrail_configured": has_gr,
        "tools_registered": len(_LOCAL_REGISTRY.list_all()),
        "scenarios_count": len(SCENARIOS),
        "allowed_s3_write_prefixes": list(cfg.allowed_s3_write_prefixes),
    }


@app.get("/tools")
def list_tools(runtime_mode: str = Query(default="auto", pattern="^(auto|local|aws)$")) -> list[dict[str, Any]]:
    selected = None if runtime_mode == "auto" else runtime_mode
    return [asdict(t) for t in _get_registry(selected).list_all()]


@app.get("/policy")
def get_policy() -> dict[str, str]:
    return {"cedar": CEDAR_POLICY_PATH.read_text(encoding="utf-8")}


@app.get("/scenarios")
def list_scenarios() -> list[dict[str, str]]:
    rt = _build_runtime("local")
    return rt["simulator"].list_scenarios()


@app.post("/simulate/{scenario_id}")
def run_simulation(
    scenario_id: str,
    runtime_mode: str = Query(default="auto", pattern="^(auto|local|aws)$"),
    enforcement_mode: str = Query(default="enforce", pattern="^(enforce|audit)$"),
) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario_id: {scenario_id}")
    selected = None if runtime_mode == "auto" else runtime_mode
    try:
        rt = _build_runtime(selected, enforcement_mode=enforcement_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result = rt["simulator"].run_scenario(scenario_id)
    return asdict(result)


@app.get("/audit")
def get_audit_log(
    limit: int = Query(default=40, ge=1, le=200),
    runtime_mode: str = Query(default="auto", pattern="^(auto|local|aws)$"),
) -> list[dict[str, Any]]:
    selected = None if runtime_mode == "auto" else runtime_mode
    return [asdict(r) for r in _get_audit_log(selected).list_recent(limit=limit)]


class AuditIngestRequest(BaseModel):
    session_id: str
    seq_id: int = Field(ge=1)
    agent_id: str = "local-cli-wrapper"
    tool_name: str
    gate: str
    outcome: str
    taint_before: str
    taint_after: str
    reason: str
    payload_sha256: str
    timestamp_utc: str


def _verify_bearer(authorization: str | None, *, required_even_if_unset: bool) -> None:
    """Constant-time Bearer token check for privileged Control Plane endpoints."""
    expected = load_config().admin_token
    if not expected:
        if required_even_if_unset:
            raise HTTPException(
                status_code=503,
                detail=(
                    "AMBERLOCK_ADMIN_TOKEN is not configured; refusing unauthenticated access "
                    "to privileged approval endpoint (fail-closed)."
                ),
            )
        return
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token or not hmac.compare_digest(token.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid or missing Bearer token.")


@app.post("/audit/ingest")
def ingest_cli_audit(
    req: AuditIngestRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, str]:
    """Ingests live decision telemetry shipped by local `amberlock stdio`/`wrap` CLI proxies."""
    _verify_bearer(authorization, required_even_if_unset=False)
    try:
        record = AuditRecord(
            session_id=req.session_id,
            seq_id=req.seq_id,
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            gate=GateName(req.gate),
            outcome=DecisionOutcome(req.outcome),
            taint_before=TaintState(req.taint_before),
            taint_after=TaintState(req.taint_after),
            reason=req.reason,
            payload_sha256=req.payload_sha256,
            timestamp_utc=req.timestamp_utc,
        )
        _get_audit_log().append(record)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "ingested", "session_id": req.session_id}


@app.get("/audit/sarif")
def export_audit_sarif(
    limit: int = Query(default=100, ge=1, le=500),
    runtime_mode: str = Query(default="auto", pattern="^(auto|local|aws)$"),
) -> dict[str, Any]:
    """Export blocked/HITL/shadow audit decisions as SARIF 2.1.0 for GitHub Code Scanning."""
    cfg = load_config()
    selected = None if runtime_mode == "auto" else runtime_mode
    records = _get_audit_log(selected).list_recent(limit=limit)
    results = []
    for r in records:
        if r.outcome == DecisionOutcome.ALLOW and "AUDIT_SHADOW_WOULD_" not in r.reason:
            continue
        level = "error" if r.outcome == DecisionOutcome.DENY else "warning"
        results.append(
            {
                "ruleId": r.gate.value,
                "level": level,
                "message": {"text": f"[{r.tool_name}] {r.reason}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"mcp://tools/{r.tool_name}"},
                        }
                    }
                ],
                "properties": {
                    "session_id": r.session_id,
                    "taint_before": r.taint_before.value,
                    "taint_after": r.taint_after.value,
                    "payload_sha256": r.payload_sha256,
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AmberLock",
                        "version": "0.2.0",
                        "informationUri": cfg.repo_url.removesuffix(".git"),
                    }
                },
                "results": results,
            }
        ],
    }


class ApprovalIssueRequest(BaseModel):
    session_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, ge=10, le=3600)


@app.post("/approvals/issue")
def issue_hitl_approval_token(
    req: ApprovalIssueRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    """Issues a short-lived, single-use, argument-bound HMAC approval token (Bearer auth required)."""
    _verify_bearer(authorization, required_even_if_unset=True)
    try:
        return _APPROVAL_AUTHORITY.issue(
            session_id=req.session_id,
            tool_name=req.tool_name,
            arguments=req.arguments,
            ttl_seconds=req.ttl_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class JsonRpcParams(BaseModel):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str
    agent_id: str = "external-mcp-client"
    presented_description: str | None = None
    approval_token: str | None = None
    approved_by_human: bool = False


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int = 1
    method: str
    params: JsonRpcParams


@app.post("/mcp/jsonrpc")
def mcp_jsonrpc_proxy(req: JsonRpcRequest) -> dict[str, Any]:
    """Standard JSON-RPC 2.0 checkpoint for real MCP clients (Claude Code, Cursor, Strands)."""
    if req.method != "tools/call":
        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "error": {"code": -32601, "message": f"Unsupported method '{req.method}'."},
        }
    rt = _build_runtime()
    try:
        call = McpCallRequest(
            session_id=req.params.session_id,
            agent_id=req.params.agent_id,
            tool_name=req.params.name,
            arguments=req.params.arguments,
            presented_description=req.params.presented_description,
            approval_token=req.params.approval_token,
            approved_by_human=req.params.approved_by_human,
        )
    except ValueError as exc:
        return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32602, "message": str(exc)}}

    verdict = rt["proxy"].handle_call(call)
    if verdict.outcome in {DecisionOutcome.DENY, DecisionOutcome.REQUIRE_APPROVAL}:
        code = -32004 if verdict.outcome == DecisionOutcome.REQUIRE_APPROVAL else -32003
        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "error": {
                "code": code,
                "message": verdict.reason,
                "data": asdict(verdict),
            },
        }
    return {"jsonrpc": "2.0", "id": req.id, "result": asdict(verdict)}


@app.post("/mcp")
def mcp_streamable_http(
    payload: dict[str, Any],
    response: Response,
    mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
) -> dict[str, Any]:
    """Stateless Streamable HTTP MCP endpoint with dynamic tools/list cloaking."""
    from amberlock.adapters.transport_stdio import StdioMcpAdapter

    session_id = mcp_session_id or f"http-{uuid.uuid4().hex[:12]}"
    response.headers["Mcp-Session-Id"] = session_id

    rt = _build_runtime()
    adapter = StdioMcpAdapter(
        proxy=rt["proxy"],
        registry=SchemaRegistry(rt["registry"]),
        taint_store=rt["taint_store"],
        session_id=session_id,
        agent_id="streamable-http-client",
        enable_cloaking=load_config().dynamic_tools_list_cloaking,
    )
    reply = adapter.handle_message(payload)
    if reply is None:
        return {"jsonrpc": "2.0", "result": {}}
    return reply


@app.get("/setup/snippets")
def get_setup_snippets() -> dict[str, dict[str, str]]:
    """Portable GitHub-backed onboarding snippets for Cursor, Claude Code, VS Code, and HTTP."""
    from amberlock.cli import build_client_snippets

    return build_client_snippets()
