"""SecretLineage port tracking encoded secret fingerprints per session (FIDES-light)."""

from __future__ import annotations

from typing import Protocol


class SecretLineagePort(Protocol):
    def record_fingerprints(self, session_id: str, fingerprints: set[str]) -> None: ...
    def get_fingerprints(self, session_id: str) -> set[str]: ...
