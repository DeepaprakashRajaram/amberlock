"""Amazon Bedrock Guardrails (ApplyGuardrail API) adapter with hard spend & size guards."""

from __future__ import annotations

import os
import threading

import boto3

from amberlock.domain.models import GuardrailReport
from amberlock.ports.guardrail import GuardrailPort


class BedrockGuardrailAdapter(GuardrailPort):
    """Calls native Amazon Bedrock ApplyGuardrail on MCP inputs & outputs."""

    def __init__(
        self,
        guardrail_id: str,
        guardrail_version: str = "DRAFT",
        region_name: str = "us-east-1",
        max_chars: int | None = None,
        max_calls: int | None = None,
    ) -> None:
        if not guardrail_id.strip():
            raise ValueError("Bedrock guardrail_id cannot be empty in aws mode")
        self._guardrail_id = guardrail_id
        self._guardrail_version = guardrail_version
        self._max_chars = (
            max_chars if max_chars is not None else int(os.getenv("AMBERLOCK_MAX_GUARDRAIL_CHARS", "10000"))
        )
        self._max_calls = (
            max_calls
            if max_calls is not None
            else int(os.getenv("AMBERLOCK_MAX_AWS_CALLS_PER_PROCESS", "200"))
        )
        self._call_count = 0
        self._lock = threading.Lock()
        self._client = boto3.client("bedrock-runtime", region_name=region_name)

    def inspect_text(self, text: str, source: str = "INPUT") -> GuardrailReport:
        # Fail-closed spend & bypass guard: reject oversized payloads rather than silently truncating
        if len(text) > self._max_chars:
            raise ValueError(
                f"Payload length {len(text)} exceeds AMBERLOCK_MAX_GUARDRAIL_CHARS={self._max_chars} "
                "(fail-closed wallet-exhaustion & truncation-bypass guard)."
            )
        # Hard per-process circuit breaker prevents runaway loops from burning AWS credits
        with self._lock:
            if self._call_count >= self._max_calls:
                raise RuntimeError(
                    f"Reached AMBERLOCK_MAX_AWS_CALLS_PER_PROCESS={self._max_calls} "
                    "(fail-closed Bedrock spend circuit breaker)."
                )
            self._call_count += 1

        api_source = "INPUT" if source.upper() == "INPUT" else "OUTPUT"
        resp = self._client.apply_guardrail(
            guardrailIdentifier=self._guardrail_id,
            guardrailVersion=self._guardrail_version,
            source=api_source,
            content=[{"text": {"text": text}}],
        )
        action = str(resp.get("action", "NONE"))
        injection_detected = action == "GUARDRAIL_INTERVENED"
        outputs = resp.get("outputs", [])
        redacted_text = outputs[0]["text"] if outputs and "text" in outputs[0] else text

        findings: list[str] = []
        redacted_count = 0
        for assessment in resp.get("assessments", []):
            cp = assessment.get("contentPolicy", {})
            for f in cp.get("filters", []):
                if f.get("action") == "BLOCKED":
                    findings.append(f"{api_source}:{f.get('type', 'CONTENT_BLOCK')}")
            sip = assessment.get("sensitiveInformationPolicy", {})
            for pii in sip.get("piiEntities", []):
                if pii.get("action") in {"ANONYMIZED", "BLOCKED"}:
                    redacted_count += 1
                    findings.append(f"{api_source}:PII_{pii.get('type', 'REDACTED')}")
            for rx in sip.get("regexes", []):
                if rx.get("action") in {"ANONYMIZED", "BLOCKED"}:
                    redacted_count += 1
                    findings.append(f"{api_source}:SECRET_{rx.get('name', 'REDACTED')}")

        if injection_detected and not findings:
            findings.append(f"{api_source}:BEDROCK_GUARDRAIL_INTERVENED")

        return GuardrailReport(
            injection_detected=injection_detected,
            redacted_text=redacted_text,
            redacted_secret_count=redacted_count,
            findings=tuple(findings),
            backend="Amazon Bedrock Guardrails (ApplyGuardrail)",
        )
