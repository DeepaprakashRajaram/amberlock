"""PolicyEngine port for Cedar / Amazon Verified Permissions evaluation."""

from __future__ import annotations

from typing import Protocol

from amberlock.domain.models import McpToolDefinition, PolicyDecision, TaintState


class PolicyEnginePort(Protocol):
    def authorize(
        self,
        agent_id: str,
        tool: McpToolDefinition,
        session_taint: TaintState,
        injection_detected: bool,
        schema_verified: bool,
    ) -> PolicyDecision: ...
