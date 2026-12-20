"""Sharp-edges fail-closed domain invariants for AmberLock."""

from __future__ import annotations

import base64
import hashlib
import hmac
import urllib.parse
from typing import Any

from .models import (
    McpToolDefinition,
    TaintState,
    ToolSensitivity,
    compute_tool_schema_hash,
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_secret_variants(secret_value: str) -> set[str]:
    """Build encoded variants (raw, base64, hex, url, reversed) for FIDES-light lineage checks."""
    clean = secret_value.strip()
    if len(clean) < 8:
        return set()
    raw_bytes = clean.encode("utf-8")
    variants = {
        clean,
        clean[::-1],
        base64.b64encode(raw_bytes).decode("ascii"),
        raw_bytes.hex(),
        urllib.parse.quote(clean, safe=""),
    }
    return {v for v in variants if len(v) >= 8}


def extract_secret_values(payload: Any) -> set[str]:
    """Extract string secret values (len >= 8) from structured tool output."""
    found: set[str] = set()
    if isinstance(payload, dict):
        for k, v in payload.items():
            if str(k).lower() in {"secret_id", "bucket", "key", "status"}:
                continue
            found.update(extract_secret_values(v))
    elif isinstance(payload, list):
        for item in payload:
            found.update(extract_secret_values(item))
    elif isinstance(payload, str):
        stripped = payload.strip()
        # Unwrap nested JSON string values like '{"db_pass":"..."}'
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                import json

                found.update(extract_secret_values(json.loads(stripped)))
                return found
            except Exception:
                pass
        if len(stripped) >= 8:
            found.add(stripped)
    return found


def detect_lineage_leak(candidate_text: str, tracked_variants: set[str]) -> bool:
    """Return True if any tracked secret variant appears inside candidate outbound text."""
    if not candidate_text or not tracked_variants:
        return False
    lowered = candidate_text.lower()
    for variant in tracked_variants:
        if variant in candidate_text or variant.lower() in lowered:
            return True
    return False


def fingerprint_variants(variants: set[str]) -> set[str]:
    return {_sha256(v) for v in variants}


def compute_next_taint_state(
    current: TaintState,
    invoked_sensitivity: ToolSensitivity,
) -> TaintState:
    """Strictly monotonic one-way taint latch: TAINTED_UNTRUSTED never downgrades."""
    if current == TaintState.TAINTED_UNTRUSTED:
        return TaintState.TAINTED_UNTRUSTED
    if invoked_sensitivity == ToolSensitivity.UNTRUSTED_SOURCE:
        return TaintState.TAINTED_UNTRUSTED
    return TaintState.CLEAN


def verify_schema_hash(
    registered: McpToolDefinition,
    presented_description: str | None,
    presented_schema: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Constant-time SHA-256 verification against MCP-010 silent rug-pull mutations."""
    desc = registered.description if presented_description is None else presented_description
    schema = registered.input_schema if presented_schema is None else presented_schema
    computed = compute_tool_schema_hash(registered.tool_name, desc, schema)
    matches = hmac.compare_digest(registered.approved_hash, computed)
    return matches, computed
