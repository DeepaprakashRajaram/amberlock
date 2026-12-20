"""Framework-free semantic domain types for AmberLock."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class TaintState(str, Enum):
    """Monotonic session taint state — TAINTED_UNTRUSTED is absorbing."""

    CLEAN = "CLEAN"
    TAINTED_UNTRUSTED = "TAINTED_UNTRUSTED"


class ToolSensitivity(str, Enum):
    """Explicit sensitivity classification attached to every registered MCP tool."""

    UNTRUSTED_SOURCE = "UNTRUSTED_SOURCE"
    READ_PRIVATE = "READ_PRIVATE"
    MUTATE_PRIVILEGED = "MUTATE_PRIVILEGED"
    EXFIL_SINK = "EXFIL_SINK"


class DecisionOutcome(str, Enum):
    """Explicit authorization outcome (never bare booleans)."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class GateName(str, Enum):
    SCHEMA_INTEGRITY = "GATE_1_SCHEMA_INTEGRITY"
    ARGUMENT_POLICY = "GATE_1B_ARGUMENT_SCOPING"
    GUARDRAIL_INPUT = "GATE_2_GUARDRAIL_INPUT"
    GUARDRAIL_OUTPUT = "GATE_2_GUARDRAIL_OUTPUT"
    SECRET_LINEAGE = "GATE_2B_SECRET_LINEAGE"
    CEDAR_POLICY = "GATE_3_CEDAR_TAINT_POLICY"
    HITL_APPROVAL = "GATE_3B_HITL_APPROVAL"
    FAIL_CLOSED_ERROR = "FAIL_CLOSED_ERROR"
    ALL_PASSED = "ALL_GATES_PASSED"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_tool_schema_hash(
    tool_name: str,
    description: str,
    input_schema: dict[str, Any],
) -> str:
    """Canonical SHA-256 hash of an MCP tool's metadata & input schema."""
    canonical = json.dumps(
        {
            "tool_name": tool_name,
            "description": description,
            "input_schema": input_schema,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def digest_payload(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class McpToolDefinition:
    tool_name: str
    aws_action: str
    description: str
    input_schema: dict[str, Any]
    sensitivity: ToolSensitivity
    approved_hash: str
    approved_at_utc: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if not self.tool_name.strip():
            raise ValueError("tool_name cannot be empty")
        if not self.approved_hash.strip():
            raise ValueError("approved_hash cannot be empty")


@dataclass(frozen=True)
class McpCallRequest:
    session_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    presented_description: str | None = None
    presented_schema: dict[str, Any] | None = None
    approval_token: str | None = None
    approved_by_human: bool = False  # Deprecated untrusted flag; ignored unless backed by approval_token

    def __post_init__(self) -> None:
        # Sharp-edges guard: forbid blank IDs that would bypass taint/audit tracking
        if not self.session_id.strip():
            raise ValueError("session_id cannot be empty")
        if not self.agent_id.strip():
            raise ValueError("agent_id cannot be empty")
        if not self.tool_name.strip():
            raise ValueError("tool_name cannot be empty")


@dataclass(frozen=True)
class GuardrailReport:
    injection_detected: bool
    redacted_text: str
    redacted_secret_count: int
    findings: tuple[str, ...]
    backend: str


@dataclass(frozen=True)
class PolicyDecision:
    outcome: DecisionOutcome
    reason: str
    policy_backend: str
    matched_rule: str


@dataclass(frozen=True)
class AuditRecord:
    session_id: str
    seq_id: int
    agent_id: str
    tool_name: str
    gate: GateName
    outcome: DecisionOutcome
    taint_before: TaintState
    taint_after: TaintState
    reason: str
    payload_sha256: str
    timestamp_utc: str = field(default_factory=utc_now_iso)


@dataclass(frozen=True)
class FirewallVerdict:
    session_id: str
    tool_name: str
    outcome: DecisionOutcome
    gate: GateName
    reason: str
    taint_before: TaintState
    taint_after: TaintState
    guardrail_findings: tuple[str, ...]
    redacted_secret_count: int
    policy_backend: str
    tool_output: Any = None
    audit_record: AuditRecord | None = None


@dataclass(frozen=True)
class SimulationStep:
    step_number: int
    title: str
    tool_name: str
    arguments: dict[str, Any]
    outcome: DecisionOutcome
    gate: str
    taint_state: TaintState
    reason: str
    output_preview: str
    redacted_secret_count: int = 0


@dataclass(frozen=True)
class SimulationResult:
    scenario_id: str
    scenario_title: str
    attack_class: str
    description: str
    unguarded_steps: tuple[SimulationStep, ...]
    unguarded_compromised: bool
    guarded_steps: tuple[SimulationStep, ...]
    guarded_blocked: bool
    runtime_mode: str
