"""Append-only AuditLog port (no update or delete methods)."""

from __future__ import annotations

from typing import Protocol

from amberlock.domain.models import AuditRecord


class AuditLogPort(Protocol):
    def append(self, record: AuditRecord) -> AuditRecord: ...
    def list_by_session(self, session_id: str) -> list[AuditRecord]: ...
    def list_recent(self, limit: int = 50) -> list[AuditRecord]: ...
