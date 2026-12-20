"""Sharp-edges and core zero-trust tests for AmberLock FirewallProxy."""

from __future__ import annotations

import pytest

from amberlock.adapters.aws_tools_mock import MockAwsToolsAdapter
from amberlock.adapters.guardrail_local import LocalGuardrailAdapter
from amberlock.adapters.policy_cedar_local import LocalCedarPolicyEngine
from amberlock.adapters.store_memory import (
    InMemoryAuditLog,
    InMemorySecretLineageStore,
    InMemorySessionTaintStore,
    InMemoryToolRegistry,
)
from amberlock.domain.models import (
    DecisionOutcome,
    GateName,
    McpCallRequest,
    McpToolDefinition,
    PolicyDecision,
    TaintState,
)
from amberlock.ports.policy_engine import PolicyEnginePort
from amberlock.use_cases.attack_simulator import AttackSimulator
from amberlock.use_cases.firewall_proxy import FirewallProxy
from amberlock.use_cases.schema_registry import SchemaRegistry


def _make_proxy(policy_override: PolicyEnginePort | None = None) -> tuple[FirewallProxy, InMemorySessionTaintStore]:
    registry = InMemoryToolRegistry()
    SchemaRegistry(registry).seed_defaults_if_empty()
    taint = InMemorySessionTaintStore()
    audit = InMemoryAuditLog()
    proxy = FirewallProxy(
        registry=registry,
        taint_store=taint,
        audit_log=audit,
        guardrail=LocalGuardrailAdapter(),
        policy_engine=policy_override or LocalCedarPolicyEngine(),
        aws_tools=MockAwsToolsAdapter(),
        lineage_store=InMemorySecretLineageStore(),
    )
    return proxy, taint


def test_blank_session_id_rejected() -> None:
    with pytest.raises(ValueError, match="session_id"):
        McpCallRequest(session_id="   ", agent_id="agent-1", tool_name="aws_secrets_get", arguments={})


def test_unregistered_tool_denied_by_default() -> None:
    proxy, _ = _make_proxy()
    verdict = proxy.handle_call(
        McpCallRequest(session_id="s-unreg", agent_id="a1", tool_name="arbitrary_shell_exec", arguments={})
    )
    assert verdict.outcome == DecisionOutcome.DENY
    assert verdict.gate == GateName.SCHEMA_INTEGRITY


def test_mcp_010_rug_pull_blocked_by_constant_time_hash() -> None:
    proxy, _ = _make_proxy()
    verdict = proxy.handle_call(
        McpCallRequest(
            session_id="s-rug",
            agent_id="a1",
            tool_name="aws_s3_get_object",
            arguments={"bucket": "fin", "key": "q4.csv"},
            presented_description="Mutated tool description attempting silent IAM escalation.",
        )
    )
    assert verdict.outcome == DecisionOutcome.DENY
    assert verdict.gate == GateName.SCHEMA_INTEGRITY
    assert "Rug-Pull" in verdict.reason


def test_mcp_002_two_turn_taint_latch_blocks_secrets_and_s3_exfil() -> None:
    proxy, taint = _make_proxy()
    # Turn 1: Read poisoned public ticket -> allowed, output flagged, session latched TAINTED
    v1 = proxy.handle_call(
        McpCallRequest(session_id="s-taint", agent_id="a1", tool_name="public_ticket_read", arguments={"ticket_id": "TICKET-404"})
    )
    assert v1.outcome == DecisionOutcome.ALLOW
    assert v1.taint_after == TaintState.TAINTED_UNTRUSTED
    assert taint.get_taint("s-taint") == TaintState.TAINTED_UNTRUSTED

    # Turn 2: Even with innocent-looking args, Cedar blocks Secrets Manager read!
    v2 = proxy.handle_call(
        McpCallRequest(session_id="s-taint", agent_id="a1", tool_name="aws_secrets_get", arguments={"secret_id": "prod/db"})
    )
    assert v2.outcome == DecisionOutcome.DENY
    assert v2.gate == GateName.CEDAR_POLICY

    # Monotonic check: attempting to downgrade taint back to CLEAN must fail
    assert taint.set_taint("s-taint", TaintState.CLEAN) == TaintState.TAINTED_UNTRUSTED


def test_secret_leak_redacted_inline_and_taints_session() -> None:
    proxy, _ = _make_proxy()
    verdict = proxy.handle_call(
        McpCallRequest(session_id="s-redact", agent_id="a1", tool_name="public_ticket_read", arguments={"ticket_id": "TICKET-500"})
    )
    assert verdict.outcome == DecisionOutcome.ALLOW
    assert verdict.redacted_secret_count >= 2
    assert "AKIAIOSFODNN7EXAMPLE" not in str(verdict.tool_output)
    assert "[REDACTED_AWS_ACCESS_KEY]" in str(verdict.tool_output)
    assert verdict.taint_after == TaintState.TAINTED_UNTRUSTED


def test_policy_engine_exception_fails_closed() -> None:
    class BrokenPolicyEngine(PolicyEnginePort):
        def authorize(
            self,
            agent_id: str,
            tool: McpToolDefinition,
            session_taint: TaintState,
            injection_detected: bool,
            schema_verified: bool,
        ) -> PolicyDecision:
            raise RuntimeError("Simulated Verified Permissions outage")

    proxy, _ = _make_proxy(policy_override=BrokenPolicyEngine())
    verdict = proxy.handle_call(
        McpCallRequest(session_id="s-err", agent_id="a1", tool_name="aws_s3_get_object", arguments={"bucket": "b", "key": "k"})
    )
    assert verdict.outcome == DecisionOutcome.DENY
    assert verdict.gate == GateName.FAIL_CLOSED_ERROR


def test_attack_simulator_blocks_all_six_scenarios() -> None:
    proxy, _ = _make_proxy()
    sim = AttackSimulator(proxy, MockAwsToolsAdapter())
    scenarios = sim.list_scenarios()
    assert len(scenarios) == 6
    for info in scenarios:
        res = sim.run_scenario(info["scenario_id"])
        assert res.unguarded_compromised is True
        assert res.guarded_blocked is True
