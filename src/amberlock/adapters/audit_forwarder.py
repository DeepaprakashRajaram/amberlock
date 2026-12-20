"""Non-blocking Forwarding AuditLog adapter: synchronous local save + async HTTP queue mirror."""

from __future__ import annotations

import queue
import threading
from dataclasses import asdict

import httpx

from amberlock.domain.models import AuditRecord
from amberlock.ports.audit_log import AuditLogPort


class ForwardingAuditLog(AuditLogPort):
    """Writes audit locally synchronously, then ships telemetry off-thread to the Control Plane."""

    def __init__(
        self,
        inner: AuditLogPort,
        control_plane_url: str | None = None,
        bearer_token: str | None = None,
        timeout_seconds: float = 1.5,
        max_queue_size: int = 256,
    ) -> None:
        self._inner = inner
        self._url = (control_plane_url or "").strip().rstrip("/")
        self._bearer_token = (bearer_token or "").strip()
        self._timeout = timeout_seconds
        self._queue: queue.Queue[dict | None] = queue.Queue(maxsize=max_queue_size)
        self._dropped_events = 0
        self._worker: threading.Thread | None = None
        if self._url:
            self._worker = threading.Thread(target=self._drain_loop, name="amberlock-audit-sync", daemon=True)
            self._worker.start()

    @property
    def dropped_events(self) -> int:
        return self._dropped_events

    def _drain_loop(self) -> None:
        headers = {"Authorization": f"Bearer {self._bearer_token}"} if self._bearer_token else {}
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            try:
                httpx.post(
                    f"{self._url}/audit/ingest",
                    json=item,
                    headers=headers,
                    timeout=self._timeout,
                )
            except httpx.HTTPError:
                # Telemetry sync outage must never disable local fail-closed firewall enforcement
                pass
            finally:
                self._queue.task_done()

    def flush(self, timeout_seconds: float = 2.0) -> None:
        """Best-effort wait for queued telemetry events to drain (used on shutdown & tests)."""
        if self._worker is None:
            return
        deadline_event = threading.Event()

        def _wait_join() -> None:
            self._queue.join()
            deadline_event.set()

        t = threading.Thread(target=_wait_join, daemon=True)
        t.start()
        deadline_event.wait(timeout=timeout_seconds)

    def append(self, record: AuditRecord) -> AuditRecord:
        # Local append stays synchronous so firewall audit integrity is always guaranteed
        saved = self._inner.append(record)
        if self._url:
            payload = asdict(saved)
            payload["gate"] = saved.gate.value
            payload["outcome"] = saved.outcome.value
            payload["taint_before"] = saved.taint_before.value
            payload["taint_after"] = saved.taint_after.value
            try:
                self._queue.put_nowait(payload)
            except queue.Full:
                self._dropped_events += 1
        return saved

    def list_by_session(self, session_id: str) -> list[AuditRecord]:
        return self._inner.list_by_session(session_id)

    def list_recent(self, limit: int = 50) -> list[AuditRecord]:
        return self._inner.list_recent(limit=limit)
