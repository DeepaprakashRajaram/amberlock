"""Amazon Verified Permissions (Cedar) runtime authorization adapter."""

from __future__ import annotations

import boto3

from amberlock.domain.models import (
    DecisionOutcome,
    McpToolDefinition,
    PolicyDecision,
    TaintState,
    ToolSensitivity,
)
from amberlock.ports.policy_engine import PolicyEnginePort


class VerifiedPermissionsPolicyEngine(PolicyEnginePort):
    """Calls native AWS Verified Permissions is_authorized() against Cedar policies."""

    def __init__(self, policy_store_id: str, region_name: str = "us-east-1") -> None:
        if not policy_store_id.strip():
            raise ValueError("Verified Permissions policy_store_id cannot be empty in aws mode")
        self._store_id = policy_store_id
        self._client = boto3.client("verifiedpermissions", region_name=region_name)

    def authorize(
        self,
        agent_id: str,
        tool: McpToolDefinition,
        session_taint: TaintState,
        injection_detected: bool,
        schema_verified: bool,
    ) -> PolicyDecision:
        resp = self._client.is_authorized(
            policyStoreId=self._store_id,
            principal={"entityType": "AmberLock::Agent", "entityId": agent_id},
            action={"actionType": "AmberLock::Action", "actionId": "invoke_tool"},
            resource={"entityType": "AmberLock::McpTool", "entityId": tool.tool_name},
            context={
                "contextMap": {
                    "session_taint": {"string": session_taint.value},
                    "injection_detected": {"boolean": injection_detected},
                }
            },
            entities={
                "entityList": [
                    {
                        "identifier": {"entityType": "AmberLock::Agent", "entityId": agent_id},
                        "attributes": {"agent_id": {"string": agent_id}},
                    },
                    {
                        "identifier": {"entityType": "AmberLock::McpTool", "entityId": tool.tool_name},
                        "attributes": {
                            "tool_name": {"string": tool.tool_name},
                            "sensitivity": {"string": tool.sensitivity.value},
                            "schema_verified": {"boolean": schema_verified},
                        },
                    },
                ]
            },
        )
        raw_decision = str(resp.get("decision", "DENY")).upper()
        determining = resp.get("determiningPolicies", [])
        rule_id = str(determining[0].get("policyId", "avp_policy")) if determining else "default_deny"

        # Parity with LocalCedarPolicyEngine: explicit forbid rules stay hard DENY,
        # while default-deny fallthrough on tainted READ_PRIVATE triggers HITL step-up.
        if raw_decision == "ALLOW":
            outcome = DecisionOutcome.ALLOW
        elif (
            not determining
            and session_taint == TaintState.TAINTED_UNTRUSTED
            and tool.sensitivity == ToolSensitivity.READ_PRIVATE
            and not injection_detected
            and schema_verified
        ):
            outcome = DecisionOutcome.REQUIRE_APPROVAL
            rule_id = "hitl_step_up_tainted_read_private"
        else:
            outcome = DecisionOutcome.DENY

        return PolicyDecision(
            outcome=outcome,
            reason=f"Verified Permissions decision={raw_decision} -> {outcome.value} (policy={rule_id}).",
            policy_backend="Amazon Verified Permissions (Cedar)",
            matched_rule=rule_id,
        )
