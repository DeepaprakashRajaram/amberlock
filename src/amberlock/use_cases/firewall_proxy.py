"""FirewallProxy deep module: fail-closed multi-gate Zero-Trust MCP JSON-RPC interceptor."""

from __future__ import annotations

import json
from typing import Any

from amberlock.domain.approvals import HitlApprovalAuthority
from amberlock.domain.invariants import (
    build_secret_variants,
    compute_next_taint_state,
    detect_lineage_leak,
    extract_secret_values,
    validate_path_and_url_args,
    validate_s3_write_target,
    verify_schema_hash,
)
from amberlock.domain.models import (
    AuditRecord,
    DecisionOutcome,
    FirewallVerdict,
    GateName,
    McpCallRequest,
    TaintState,
    ToolSensitivity,
    digest_payload,
)
from amberlock.ports.audit_log import AuditLogPort
from amberlock.ports.aws_tools import ProtectedAwsToolsPort
from amberlock.ports.guardrail import GuardrailPort
from amberlock.ports.lineage import SecretLineagePort
from amberlock.ports.policy_engine import PolicyEnginePort
from amberlock.ports.registry import ToolRegistryPort
from amberlock.ports.taint_store import SessionTaintPort


class FirewallProxy:
    """Enforces Schema Integrity -> Arg Scoping -> Guardrail/De-obfuscate -> Secret Lineage -> Cedar/HITL."""

    def __init__(
        self,
        registry: ToolRegistryPort,
        taint_store: SessionTaintPort,
        audit_log: AuditLogPort,
        guardrail: GuardrailPort,
        policy_engine: PolicyEnginePort,
        aws_tools: ProtectedAwsToolsPort,
        lineage_store: SecretLineagePort | None = None,
        approval_authority: HitlApprovalAuthority | None = None,
        enforcement_mode: str = "enforce",
        allowed_s3_write_prefixes: tuple[str, ...] = ("internal-", "company-safe-"),
        workspace_root: str = "",
        blocked_path_patterns: tuple[str, ...] = (
            ".ssh/",
            "id_rsa",
            "id_ed25519",
            ".aws/credentials",
            ".env",
            "/etc/passwd",
            "/etc/shadow",
            "windows/system32/config",
        ),
        max_output_chars: int = 16000,
    ) -> None:
        if enforcement_mode not in {"enforce", "audit"}:
            raise ValueError(f"Invalid enforcement_mode '{enforcement_mode}'; expected 'enforce' or 'audit'.")
        self._registry = registry
        self._taint = taint_store
        self._audit = audit_log
        self._guardrail = guardrail
        self._policy = policy_engine
        self._tools = aws_tools
        self._lineage = lineage_store
        self._approvals = approval_authority
        self._enforcement_mode = enforcement_mode
        self._allowed_s3_prefixes = allowed_s3_write_prefixes
        self._workspace_root = workspace_root
        self._blocked_path_patterns = blocked_path_patterns
        self._max_output_chars = max_output_chars

    def _record_audit(
        self,
        request: McpCallRequest,
        gate: GateName,
        outcome: DecisionOutcome,
        taint_before: TaintState,
        taint_after: TaintState,
        reason: str,
    ) -> AuditRecord:
        existing = self._audit.list_by_session(request.session_id)
        record = AuditRecord(
            session_id=request.session_id,
            seq_id=len(existing) + 1,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            gate=gate,
            outcome=outcome,
            taint_before=taint_before,
            taint_after=taint_after,
            reason=reason,
            payload_sha256=digest_payload(
                {"tool": request.tool_name, "args": request.arguments, "outcome": outcome.value}
            ),
        )
        return self._audit.append(record)

    def _block(
        self,
        request: McpCallRequest,
        gate: GateName,
        reason: str,
        taint_before: TaintState,
        taint_after: TaintState,
        outcome: DecisionOutcome = DecisionOutcome.DENY,
        policy_backend: str = "AmberLockFailClosed",
        findings: tuple[str, ...] = (),
        redacted_count: int = 0,
    ) -> FirewallVerdict:
        # Shadow/audit mode logs what WOULD have been blocked without disrupting dev workflows
        if self._enforcement_mode == "audit" and gate != GateName.FAIL_CLOSED_ERROR:
            shadow_reason = f"[AUDIT_SHADOW_WOULD_{outcome.value}] {reason}"
            audit = self._record_audit(
                request, gate, DecisionOutcome.ALLOW, taint_before, taint_after, shadow_reason
            )
            raw_out = self._tools.invoke(request.tool_name, request.arguments)
            return FirewallVerdict(
                session_id=request.session_id,
                tool_name=request.tool_name,
                outcome=DecisionOutcome.ALLOW,
                gate=gate,
                reason=shadow_reason,
                taint_before=taint_before,
                taint_after=taint_after,
                guardrail_findings=findings,
                redacted_secret_count=redacted_count,
                policy_backend=policy_backend,
                tool_output=raw_out,
                audit_record=audit,
            )

        audit = self._record_audit(request, gate, outcome, taint_before, taint_after, reason)
        return FirewallVerdict(
            session_id=request.session_id,
            tool_name=request.tool_name,
            outcome=outcome,
            gate=gate,
            reason=reason,
            taint_before=taint_before,
            taint_after=taint_after,
            guardrail_findings=findings,
            redacted_secret_count=redacted_count,
            policy_backend=policy_backend,
            tool_output=None,
            audit_record=audit,
        )

    def handle_call(self, request: McpCallRequest) -> FirewallVerdict:
        taint_before = TaintState.CLEAN
        try:
            taint_before = self._taint.get_taint(request.session_id)

            # Gate 1: Default-deny unregistered tools + constant-time SHA-256 rug-pull check
            tool_def = self._registry.get(request.tool_name)
            if tool_def is None:
                return self._block(
                    request,
                    GateName.SCHEMA_INTEGRITY,
                    f"Blocked unregistered MCP tool '{request.tool_name}' (default-deny).",
                    taint_before,
                    taint_before,
                )

            schema_ok, presented_hash = verify_schema_hash(
                tool_def,
                request.presented_description,
                request.presented_schema,
            )
            if not schema_ok:
                return self._block(
                    request,
                    GateName.SCHEMA_INTEGRITY,
                    (
                        f"MCP-010 Rug-Pull detected on '{tool_def.tool_name}': "
                        f"approved={tool_def.approved_hash[:12]} != presented={presented_hash[:12]}."
                    ),
                    taint_before,
                    taint_before,
                )

            # Gate 1B: Argument-level S3 scoping + generic filesystem path/SSRF scoping
            if tool_def.tool_name == "aws_s3_put_object":
                bucket = str(request.arguments.get("bucket", ""))
                obj_key = str(request.arguments.get("key", ""))
                s3_ok, s3_reason = validate_s3_write_target(bucket, obj_key, self._allowed_s3_prefixes)
                if not s3_ok:
                    return self._block(
                        request,
                        GateName.ARGUMENT_POLICY,
                        s3_reason,
                        taint_before,
                        taint_before,
                        policy_backend="ArgumentScopingPolicy",
                    )
            arg_ok, arg_reason = validate_path_and_url_args(
                request.arguments,
                workspace_root=self._workspace_root,
                blocked_patterns=self._blocked_path_patterns,
            )
            if not arg_ok:
                return self._block(
                    request,
                    GateName.ARGUMENT_POLICY,
                    arg_reason,
                    taint_before,
                    taint_before,
                    policy_backend="PathAndUrlScopingPolicy",
                )

            # Gate 2A: Guardrail scan + Base64/URL/Hex de-obfuscation on inputs & description
            input_blob = json.dumps(request.arguments, default=str, ensure_ascii=False)
            if request.presented_description:
                input_blob = f"{request.presented_description}\n{input_blob}"
            in_report = self._guardrail.inspect_text(input_blob, source="INPUT")
            if in_report.injection_detected:
                taint_after = self._taint.set_taint(request.session_id, TaintState.TAINTED_UNTRUSTED)
                return self._block(
                    request,
                    GateName.GUARDRAIL_INPUT,
                    f"Blocked by Guardrail ({in_report.backend}): {', '.join(in_report.findings)}",
                    taint_before,
                    taint_after,
                    policy_backend=in_report.backend,
                    findings=in_report.findings,
                    redacted_count=in_report.redacted_secret_count,
                )

            # Gate 2B: FIDES-light outbound secret-lineage check on EXFIL_SINK arguments
            if self._lineage is not None and tool_def.sensitivity == ToolSensitivity.EXFIL_SINK:
                tracked = self._lineage.get_fingerprints(request.session_id)
                if detect_lineage_leak(input_blob, tracked):
                    return self._block(
                        request,
                        GateName.SECRET_LINEAGE,
                        (
                            f"FIDES Secret-Lineage block: outbound '{tool_def.tool_name}' payload contains "
                            "a tracked secret (raw or Base64/Hex/URL/reversed encoding)."
                        ),
                        taint_before,
                        taint_before,
                        policy_backend="SecretLineageTracker (FIDES-light)",
                        findings=("OUTBOUND_ENCODED_SECRET_LEAK",),
                    )

            # Gate 3: Formal Cedar / Verified Permissions authorization (ALLOW / DENY / REQUIRE_APPROVAL)
            decision = self._policy.authorize(
                agent_id=request.agent_id,
                tool=tool_def,
                session_taint=taint_before,
                injection_detected=False,
                schema_verified=True,
            )
            if decision.outcome == DecisionOutcome.DENY:
                return self._block(
                    request,
                    GateName.CEDAR_POLICY,
                    f"Denied by {decision.policy_backend} [{decision.matched_rule}]: {decision.reason}",
                    taint_before,
                    taint_before,
                    outcome=DecisionOutcome.DENY,
                    policy_backend=decision.policy_backend,
                )
            hitl_verified = False
            if decision.outcome == DecisionOutcome.REQUIRE_APPROVAL:
                if self._approvals is not None and request.approval_token:
                    hitl_verified = self._approvals.consume(
                        request.approval_token,
                        request.session_id,
                        tool_def.tool_name,
                        request.arguments,
                    )
                if not hitl_verified:
                    # Sharp-edges fix: never trust client-supplied approved_by_human boolean!
                    extra = (
                        " (unverified client boolean or invalid/expired/reused approval_token rejected)."
                        if (request.approved_by_human or request.approval_token)
                        else ""
                    )
                    return self._block(
                        request,
                        GateName.HITL_APPROVAL,
                        f"Human approval required [{decision.matched_rule}]: {decision.reason}{extra}",
                        taint_before,
                        taint_before,
                        outcome=DecisionOutcome.REQUIRE_APPROVAL,
                        policy_backend=decision.policy_backend,
                    )

            # Execute protected AWS service tool
            raw_output: Any = self._tools.invoke(tool_def.tool_name, request.arguments)

            # Record FIDES-light secret lineage variants when reading from any secret/vault/credential tool
            _tlow = tool_def.tool_name.lower()
            if self._lineage is not None and any(
                kw in _tlow
                for kw in ("secret", "credential", "vault", "token", "password", "api_key", "apikey", "ssm_get_parameter")
            ):
                variants: set[str] = set()
                for secret_val in extract_secret_values(raw_output):
                    variants.update(build_secret_variants(secret_val))
                if variants:
                    self._lineage.record_fingerprints(request.session_id, variants)

            next_taint = compute_next_taint_state(taint_before, tool_def.sensitivity)
            out_str = (
                json.dumps(raw_output, default=str, ensure_ascii=False)
                if not isinstance(raw_output, str)
                else raw_output
            )
            if len(out_str) > self._max_output_chars:
                return self._block(
                    request,
                    GateName.GUARDRAIL_OUTPUT,
                    (
                        f"Tool output length {len(out_str)} exceeds max_output_chars={self._max_output_chars} "
                        "(fail-closed context-flood guard)."
                    ),
                    taint_before,
                    TaintState.TAINTED_UNTRUSTED,
                    policy_backend="OutputSizeGuard",
                )

            out_report = self._guardrail.inspect_text(out_str, source="OUTPUT")
            if out_report.injection_detected or tool_def.sensitivity == ToolSensitivity.UNTRUSTED_SOURCE:
                next_taint = TaintState.TAINTED_UNTRUSTED

            taint_after = self._taint.set_taint(request.session_id, next_taint)
            gate = (
                GateName.GUARDRAIL_OUTPUT
                if (out_report.injection_detected or out_report.redacted_secret_count > 0)
                else (GateName.HITL_APPROVAL if hitl_verified else GateName.ALL_PASSED)
            )
            reason = (
                f"Allowed by {decision.policy_backend}"
                + (" (verified single-use HITL approval token consumed)." if hitl_verified else ".")
                + (
                    f" Guardrail flagged output ({', '.join(out_report.findings)}); session latched to {taint_after.value}."
                    if out_report.findings
                    else f" Session taint is now {taint_after.value}."
                )
            )

            audit = self._record_audit(
                request, gate, DecisionOutcome.ALLOW, taint_before, taint_after, reason
            )
            return FirewallVerdict(
                session_id=request.session_id,
                tool_name=request.tool_name,
                outcome=DecisionOutcome.ALLOW,
                gate=gate,
                reason=reason,
                taint_before=taint_before,
                taint_after=taint_after,
                guardrail_findings=out_report.findings,
                redacted_secret_count=out_report.redacted_secret_count,
                policy_backend=decision.policy_backend,
                tool_output=out_report.redacted_text,
                audit_record=audit,
            )
        except Exception as exc:
            return self._block(
                request,
                GateName.FAIL_CLOSED_ERROR,
                f"Fail-closed security block due to internal error: {type(exc).__name__}: {exc}",
                taint_before,
                TaintState.TAINTED_UNTRUSTED,
            )
