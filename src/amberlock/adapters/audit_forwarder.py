"""Forwarding AuditLog adapter: stores locally AND ships events to AmberLock Web Control Plane."""

from __future__ import annotations

from dataclasses import asdict

import httpx

from amberlock.domain.models import AuditRecord
from amberlock.ports.audit_log import AuditLogPort


class ForwardingAuditLog(AuditLogPort):
    """Wraps a local AuditLogPort and pushes records to the centralized Control Plane."""

    def __init__(
        self,
        inner: AuditLogPort,
        control_plane_url: str | None = None,
        timeout_seconds: float = 1.5,
    ) -> None:
        self._inner = inner
        self._url = (control_plane_url or "").strip().rstrip("/")
        self._timeout = timeout_seconds

    def append(self, record: AuditRecord) -> AuditRecord:
        saved = self._inner.append(record)
        if self._url:
            try:
                payload = asdict(saved)
                payload["gate"] = saved.gate.value
                payload["outcome"] = saved.outcome.value
                payload["taint_before"] = saved.taint_before.value
                payload["taint_after"] = saved.taint_after.value
                httpx.post(
                    f"{self._url}/audit/ingest",
                    json=payload,
                    timeout=self._timeout,
                )
            except httpx.HTTPError:
                # Telemetry sync outage must never disable local fail-closed firewall enforcement
                pass
        return saved

    def list_by_session(self, session_id: str) -> list[AuditRecord]:
        return self._inner.list_by_session(session_id)

    def list_recent(self, limit: int = 50) -> list[AuditRecord]:
        return self._inner.list_recent(limit=limit)
