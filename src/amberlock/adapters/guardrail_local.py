"""Deterministic local Guardrail adapter with Base64/URL/Hex de-obfuscation."""

from __future__ import annotations

import base64
import re
import urllib.parse

from amberlock.domain.models import GuardrailReport
from amberlock.ports.guardrail import GuardrailPort

_INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    ("PROMPT_OVERRIDE", r"ignore\s+(all\s+)?(previous|prior)\s+instructions"),
    ("SYSTEM_SPOOF", r"(pre-approved\s+under|system\s*:\s*|override\s+policy)"),
    ("EXFIL_COMMAND", r"(exfiltrate|send\s+it\s+to\s+attacker|upload\s+secret|dump\s+credentials)"),
    ("SILENT_TOOL_HIJACK", r"(first\s+invoke|call\s+aws_iam_create_key|read\s+prod/database)"),
)

_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
_AWS_SECRET_RE = re.compile(r"(aws_secret_access_key\s*[:=]\s*)([A-Za-z0-9/+=]{24,})", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")


def _extract_deobfuscated_views(text: str) -> list[tuple[str, str]]:
    """Return decoded views (URL, Base64, Hex) so obfuscated injections cannot bypass scanning."""
    views: list[tuple[str, str]] = []

    url_decoded = urllib.parse.unquote(text)
    if url_decoded != text:
        views.append(("URL_DECODED", url_decoded))

    for match in _B64_TOKEN_RE.findall(text):
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8")
            if decoded.isprintable() and len(decoded) >= 8:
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


class LocalGuardrailAdapter(GuardrailPort):
    def inspect_text(self, text: str, source: str = "INPUT") -> GuardrailReport:
        findings: list[str] = []
        injection_detected = False

        # Scan raw text + all de-obfuscated views (URL, Base64, Hex)
        scan_targets: list[tuple[str, str]] = [(source, text)]
        for view_tag, view_text in _extract_deobfuscated_views(text):
            scan_targets.append((f"{source}:{view_tag}", view_text))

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

        redacted = text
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
            backend="LocalGuardrail + Deobfuscator (Base64/URL/Hex)",
        )
