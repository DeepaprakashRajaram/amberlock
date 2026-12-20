"""Guardrail port for indirect prompt-injection inspection and secret/PII redaction."""

from __future__ import annotations

from typing import Protocol

from amberlock.domain.models import GuardrailReport


class GuardrailPort(Protocol):
    def inspect_text(self, text: str, source: str = "INPUT") -> GuardrailReport: ...
