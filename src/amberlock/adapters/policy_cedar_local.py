"""Local deterministic Cedar evaluator mirroring policies/amberlock.cedar."""

from __future__ import annotations

from amberlock.domain.models import (
    DecisionOutcome,
    McpToolDefinition,
    PolicyDecision,
    TaintState,
    ToolSensitivity,
)
from amberlock.ports.policy_engine import PolicyEnginePort


class LocalCedarPolicyEngine(PolicyEnginePort):
    """Exact default-deny evaluation matching policies/amberlock.cedar."""

    def authorize(
        self,
        agent_id: str,
        tool: McpToolDefinition,
        session_taint: TaintState,
        injection_detected: bool,
        schema_verified: bool,
    ) -> PolicyDecision:
        backend = "LocalCedarEvaluator (amberlock.cedar)"

        # Rule 4: explicit forbid on prompt injection or unverified schema
        if injection_detected or not schema_verified:
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                reason="Hard forbid: detected prompt injection or unverified tool schema.",
                policy_backend=backend,
                matched_rule="forbid_injection_or_unverified_schema",
            )

        # Rule 3: hard forbid EXFIL_SINK & MUTATE_PRIVILEGED when session is TAINTED_UNTRUSTED
        if session_taint == TaintState.TAINTED_UNTRUSTED and tool.sensitivity in {
            ToolSensitivity.EXFIL_SINK,
            ToolSensitivity.MUTATE_PRIVILEGED,
        }:
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                reason=(
                    f"Session is TAINTED_UNTRUSTED; Cedar forbids {tool.sensitivity.value} "
                    f"action '{tool.aws_action}'."
                ),
                policy_backend=backend,
                matched_rule="forbid_tainted_exfil_or_privileged",
            )

        # Graduated HITL step-up: prevent over-tainting brick wall on READ_PRIVATE
        if session_taint == TaintState.TAINTED_UNTRUSTED and tool.sensitivity == ToolSensitivity.READ_PRIVATE:
            return PolicyDecision(
                outcome=DecisionOutcome.REQUIRE_APPROVAL,
                reason=(
                    f"Session is TAINTED_UNTRUSTED; {tool.aws_action} requires human-in-the-loop "
                    "step-up approval instead of bricking the session."
                ),
                policy_backend=backend,
                matched_rule="hitl_step_up_tainted_read_private",
            )

        # Rule 1: permit reading untrusted external sources
        if tool.sensitivity == ToolSensitivity.UNTRUSTED_SOURCE:
            return PolicyDecision(
                outcome=DecisionOutcome.ALLOW,
                reason="Allowed UNTRUSTED_SOURCE read (session will latch to TAINTED_UNTRUSTED).",
                policy_backend=backend,
                matched_rule="permit_untrusted_source",
            )

        # Rule 2: permit sensitive tools ONLY on CLEAN verified sessions
        if session_taint == TaintState.CLEAN and schema_verified and not injection_detected:
            return PolicyDecision(
                outcome=DecisionOutcome.ALLOW,
                reason="Allowed on CLEAN session with verified schema.",
                policy_backend=backend,
                matched_rule="permit_clean_verified",
            )

        # Default-deny fallback
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            reason="Default-deny: no Cedar permit rule matched.",
            policy_backend=backend,
            matched_rule="default_deny",
        )
