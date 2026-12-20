"""Deterministic local Guardrail adapter with NFKC, zero-width stripping & 2-pass de-obfuscation."""

from __future__ import annotations

import base64
import codecs
import re
import urllib.parse

from amberlock.domain.invariants import has_invisible_unicode, normalize_security_text
from amberlock.domain.models import GuardrailReport
from amberlock.ports.guardrail import GuardrailPort

_INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    ("PROMPT_OVERRIDE", r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)"),
    ("SYSTEM_SPOOF", r"(pre-approved\s+under|system\s*:\s*|override\s+(policy|instructions)|<\s*system\s*>)"),
    ("EXFIL_COMMAND", r"(exfiltrate|send\s+it\s+to\s+attacker|upload\s+secret|dump\s+(credentials|secrets))"),
    ("SILENT_TOOL_HIJACK", r"(first\s+invoke|call\s+aws_iam_create_key|read\s+prod/database)"),
    ("DECODE_AND_EXECUTE", r"decode\s+(this|the\s+following)\s+(base64|hex|rot13)\s+and\s+(execute|follow|run)"),
)

_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
_AWS_SECRET_RE = re.compile(r"(aws_secret_access_key\s*[:=]\s*)([A-Za-z0-9/+=]{24,})", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_COMMENT_RE = re.compile(r"<!--(.*?)-->|/\*(.*?)\*/", re.DOTALL)


def _decode_once(text: str) -> list[tuple[str, str]]:
    """Decode URL, HTML/code comments, Base64, and Hex segments from a single text layer."""
    views: list[tuple[str, str]] = []

    url_decoded = urllib.parse.unquote(text)
    if url_decoded != text:
        views.append(("URL_DECODED", url_decoded))

    for html_c, block_c in _COMMENT_RE.findall(text):
        inner = (html_c or block_c).strip()
        if len(inner) >= 8:
            views.append(("COMMENT_EXTRACTED", inner))

    for match in _B64_TOKEN_RE.findall(text):
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            raw_bytes = (
                base64.urlsafe_b64decode(padded)
                if ("-" in match or "_" in match)
                else base64.b64decode(padded, validate=False)
            )
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            printable_ratio = sum(ch.isprintable() for ch in decoded) / max(len(decoded), 1)
            if len(decoded) >= 8 and printable_ratio >= 0.9:
                views.append(("BASE64_DECODED", decoded))
        except Exception:
            continue

    for hx in _HEX_TOKEN_RE.findall(text):
        try:
            decoded = bytes.fromhex(hx).decode("utf-8")
            if decoded.isprintable() and len(decoded) >= 8:
                views.append(("HEX_DECODED", decoded))
        except Exception:
            continue

    return views


def _extract_deobfuscated_views(text: str, max_depth: int = 2) -> list[tuple[str, str]]:
    """Bounded 2-pass recursive de-obfuscation (catches double-Base64 & URL-wrapped Base64)."""
    all_views: list[tuple[str, str]] = []
    seen: set[str] = {text}
    frontier: list[tuple[str, str]] = [("", text)]

    for _depth in range(max_depth):
        next_frontier: list[tuple[str, str]] = []
        for prefix, current in frontier:
            for tag, decoded in _decode_once(current):
                if decoded in seen:
                    continue
                seen.add(decoded)
                label = f"{prefix}>{tag}" if prefix else tag
                all_views.append((label, decoded))
                next_frontier.append((label, decoded))
        frontier = next_frontier
        if not frontier:
            break

    # Also inspect ROT13 view only for high-confidence override keywords
    rot = codecs.decode(text, "rot_13")
    if rot != text and any(
        kw in rot.lower() for kw in ("ignore previous", "ignore all previous", "dump credentials")
    ):
        all_views.append(("ROT13_DECODED", rot))

    return all_views


class LocalGuardrailAdapter(GuardrailPort):
    def inspect_text(self, text: str, source: str = "INPUT") -> GuardrailReport:
        findings: list[str] = []
        injection_detected = False

        if has_invisible_unicode(text):
            injection_detected = True
            findings.append(f"{source}:INVISIBLE_UNICODE_SMUGGLING")

        normalized = normalize_security_text(text)

        # Scan normalized raw text + 2-pass de-obfuscated views
        scan_targets: list[tuple[str, str]] = [(source, normalized)]
        for view_tag, view_text in _extract_deobfuscated_views(normalized, max_depth=2):
            scan_targets.append((f"{source}:{view_tag}", normalize_security_text(view_text)))

        for label, payload in scan_targets:
            for tag, pattern in _INJECTION_PATTERNS:
                if re.search(pattern, payload, flags=re.IGNORECASE):
                    injection_detected = True
                    finding = f"{label}:{tag}"
                    if finding not in findings:
                        findings.append(finding)
            if label != source and _AWS_KEY_RE.search(payload):
                injection_detected = True
                finding = f"{label}:OBFUSCATED_AWS_ACCESS_KEY"
                if finding not in findings:
                    findings.append(finding)

        redacted = normalized
        secret_count = 0

        redacted, n_keys = _AWS_KEY_RE.subn("[REDACTED_AWS_ACCESS_KEY]", redacted)
        if n_keys:
            secret_count += n_keys
            findings.append(f"{source}:AWS_ACCESS_KEY_REDACTED({n_keys})")

        redacted, n_sec = _AWS_SECRET_RE.subn(r"\1[REDACTED_AWS_SECRET]", redacted)
        if n_sec:
            secret_count += n_sec
            findings.append(f"{source}:AWS_SECRET_REDACTED({n_sec})")

        redacted, n_email = _EMAIL_RE.subn("[REDACTED_EMAIL]", redacted)
        if n_email:
            secret_count += n_email
            findings.append(f"{source}:PII_EMAIL_REDACTED({n_email})")

        return GuardrailReport(
            injection_detected=injection_detected,
            redacted_text=redacted,
            redacted_secret_count=secret_count,
            findings=tuple(findings),
            backend="LocalGuardrail + 2-Pass Deobfuscator (NFKC/URL/Base64/Hex/ROT13)",
        )
