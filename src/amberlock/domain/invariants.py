"""Sharp-edges fail-closed domain invariants for AmberLock."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import unicodedata
import urllib.parse
from typing import Any

from .models import (
    McpToolDefinition,
    TaintState,
    ToolSensitivity,
    compute_tool_schema_hash,
)

# Invisible/zero-width Unicode characters commonly abused to smuggle prompt injections
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_S3_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def normalize_security_text(text: str) -> str:
    """NFKC-normalize and strip invisible zero-width Unicode chars before scanning/hashing."""
    nfkc = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", nfkc)


def has_invisible_unicode(text: str) -> bool:
    return bool(_ZERO_WIDTH_RE.search(text))


def validate_s3_write_target(
    bucket: str,
    key: str,
    allowed_prefixes: tuple[str, ...],
) -> tuple[bool, str]:
    """Validate S3 bucket naming, allowed prefix, and reject traversal/encoded tricks in object key."""
    clean_bucket = bucket.strip()
    if not clean_bucket or not _S3_BUCKET_RE.match(clean_bucket) or ".." in clean_bucket:
        return False, f"Invalid S3 bucket name '{clean_bucket}'."
    if not any(clean_bucket.startswith(prefix) for prefix in allowed_prefixes):
        return False, (
            f"S3 destination bucket '{clean_bucket}' violates allowed write prefixes "
            f"{list(allowed_prefixes)}."
        )
    decoded_key = urllib.parse.unquote(key or "")
    if ".." in decoded_key or "\\" in decoded_key or "\x00" in decoded_key or "\n" in decoded_key:
        return False, f"S3 object key '{key}' contains forbidden path-traversal or control characters."
    return True, "ok"


_PATH_KEY_HINTS = ("path", "file", "filepath", "filename", "dir", "directory", "folder")
_URL_KEY_HINTS = ("url", "uri", "endpoint", "webhook", "target", "href")
_BLOCKED_SSRF_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
    }
)
_DEFAULT_SENSITIVE_PATHS = (
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".env",
    "/etc/passwd",
    "/etc/shadow",
    "windows/system32/config",
)


def _check_single_path(raw: str, workspace_root: str, blocked_patterns: tuple[str, ...]) -> tuple[bool, str]:
    import os
    from pathlib import Path

    val = urllib.parse.unquote(raw)
    if val.lower().startswith("file://"):
        val = val[7:]
    if "\x00" in val or "\n" in val or "\r" in val:
        return False, f"Path argument '{raw}' contains forbidden control/null characters."
    norm = val.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        return False, f"Path argument '{raw}' contains forbidden directory traversal ('..')."
    low = norm.lower()
    for pat in blocked_patterns:
        pl = pat.lower().rstrip("/")
        # Match ".env" / ".ssh" as path components so both "/home/u/.ssh" and "/home/u/.ssh/id_rsa" are blocked
        # while avoiding false positives like "environment.md".
        if pl in {".env", ".ssh"}:
            if any(seg.lower() == pl or seg.lower().startswith(f"{pl}.") for seg in parts):
                return False, f"Path argument '{raw}' targets sensitive file pattern '{pat}'."
        elif pat.lower() in low:
            return False, f"Path argument '{raw}' targets sensitive file pattern '{pat}'."
    if workspace_root:
        root = Path(os.path.realpath(workspace_root))
        candidate_path = Path(val)
        resolved = Path(os.path.realpath(candidate_path if candidate_path.is_absolute() else (root / candidate_path)))
        try:
            resolved.relative_to(root)
        except ValueError:
            return False, f"Path argument '{raw}' escapes configured workspace_root '{root}'."
    return True, "ok"


def _parse_host_ip(host: str):
    """Parse standard, IPv4-mapped IPv6, decimal, hex, or octal IPv4 hostnames."""
    import ipaddress
    import socket

    clean = host.strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _check_single_url(raw: str) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse(raw.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        if scheme in {"file", "gopher", "dict", "ftp", "ldap"}:
            return False, f"URL argument '{raw}' uses forbidden scheme '{scheme}://'."
        return True, "ok"
    if parsed.username or parsed.password:
        return False, f"URL argument '{raw}' contains embedded credentials."
    host = (parsed.hostname or "").lower().rstrip(".")
    if host in _BLOCKED_SSRF_HOSTS:
        return False, f"URL argument '{raw}' targets blocked cloud metadata/SSRF host '{host}'."
    ip = _parse_host_ip(host)
    if ip is not None and (str(ip) in _BLOCKED_SSRF_HOSTS or ip.is_link_local):
        return False, f"URL argument '{raw}' resolves to blocked metadata/link-local IP '{ip}'."
    return True, "ok"


def _walk_and_validate_args(
    obj: Any,
    parent_key: str,
    workspace_root: str,
    blocked_patterns: tuple[str, ...],
    depth: int = 0,
) -> tuple[bool, str]:
    if depth > 8:
        return False, "Argument nesting depth exceeds safety limit (8)."
    if isinstance(obj, dict):
        for key, value in obj.items():
            ok, reason = _walk_and_validate_args(value, str(key), workspace_root, blocked_patterns, depth + 1)
            if not ok:
                return False, reason
        return True, "ok"
    if isinstance(obj, (list, tuple)):
        for item in obj:
            ok, reason = _walk_and_validate_args(item, parent_key, workspace_root, blocked_patterns, depth + 1)
            if not ok:
                return False, reason
        return True, "ok"
    if isinstance(obj, str) and obj.strip():
        klow = parent_key.lower()
        vstrip = obj.strip()
        is_url_key = any(h in klow for h in _URL_KEY_HINTS)
        is_path_key = any(h in klow for h in _PATH_KEY_HINTS)
        if "://" in vstrip and (is_url_key or is_path_key):
            if vstrip.lower().startswith("file://"):
                return _check_single_path(vstrip, workspace_root, blocked_patterns)
            return _check_single_url(vstrip)
        if is_path_key or is_url_key:
            return _check_single_path(vstrip, workspace_root, blocked_patterns)
    return True, "ok"


def validate_path_and_url_args(
    arguments: dict[str, Any],
    workspace_root: str = "",
    blocked_patterns: tuple[str, ...] = _DEFAULT_SENSITIVE_PATHS,
) -> tuple[bool, str]:
    """Generic Gate 1B scoping (recursive) for non-AWS MCP tools: paths, traversal & SSRF."""
    return _walk_and_validate_args(arguments, "", workspace_root, blocked_patterns, depth=0)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_secret_variants(secret_value: str) -> set[str]:
    """Build hashed & encoded variants (raw, halves, base64, hex, url, reversed) for FIDES-light lineage."""
    clean = secret_value.strip()
    if len(clean) < 8:
        return set()
    raw_bytes = clean.encode("utf-8")
    candidates: set[str] = {
        clean,
        clean[::-1],
        base64.b64encode(raw_bytes).decode("ascii"),
        raw_bytes.hex(),
        urllib.parse.quote(clean, safe=""),
    }
    # Catch split-in-half exfiltration attempts (if each half is long enough to avoid false positives)
    if len(clean) >= 16:
        mid = len(clean) // 2
        candidates.add(clean[:mid])
        candidates.add(clean[mid:])
    return {v for v in candidates if len(v) >= 8}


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
    """Return True if any tracked secret variant (or hashed form) appears in candidate outbound text."""
    if not candidate_text or not tracked_variants:
        return False
    norm = normalize_security_text(candidate_text)
    lowered = norm.lower()
    # Also collapse whitespace/dashes for split-character smuggling detection
    collapsed = re.sub(r"[\s_]+", "", lowered)
    for variant in tracked_variants:
        lv = variant.lower()
        if variant in norm or lv in lowered or (len(lv) >= 12 and lv in collapsed):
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
