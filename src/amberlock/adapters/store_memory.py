"""In-memory adapters for ToolRegistry, SessionTaint, and append-only AuditLog."""

from __future__ import annotations

from collections import defaultdict

from amberlock.domain.models import AuditRecord, McpToolDefinition, TaintState
from amberlock.ports.audit_log import AuditLogPort
from amberlock.ports.lineage import SecretLineagePort
from amberlock.ports.registry import ToolRegistryPort
from amberlock.ports.taint_store import SessionTaintPort


class InMemorySecretLineageStore(SecretLineagePort):
    """Stores encoded secret variants per session for FIDES-light outbound leak blocking."""

    def __init__(self) -> None:
        self._store: dict[str, set[str]] = defaultdict(set)

    def record_fingerprints(self, session_id: str, fingerprints: set[str]) -> None:
        self._store[session_id].update(fingerprints)

    def get_fingerprints(self, session_id: str) -> set[str]:
        return set(self._store.get(session_id, set()))


class InMemoryToolRegistry(ToolRegistryPort):
    def __init__(self) -> None:
        self._tools: dict[str, McpToolDefinition] = {}

    def register(self, definition: McpToolDefinition) -> McpToolDefinition:
        self._tools[definition.tool_name] = definition
        return definition

    def get(self, tool_name: str) -> McpToolDefinition | None:
        return self._tools.get(tool_name)

    def list_all(self) -> list[McpToolDefinition]:
        return list(self._tools.values())


class InMemorySessionTaintStore(SessionTaintPort):
    def __init__(self) -> None:
        self._state: dict[str, TaintState] = {}

    def get_taint(self, session_id: str) -> TaintState:
        return self._state.get(session_id, TaintState.CLEAN)

    def set_taint(self, session_id: str, new_state: TaintState) -> TaintState:
        current = self.get_taint(session_id)
        # Monotonic one-way latch enforced at storage layer too
        if current == TaintState.TAINTED_UNTRUSTED:
            return TaintState.TAINTED_UNTRUSTED
        self._state[session_id] = new_state
        return new_state


class InMemoryAuditLog(AuditLogPort):
    def __init__(self) -> None:
        self._by_session: dict[str, list[AuditRecord]] = defaultdict(list)
        self._all: list[AuditRecord] = []

    def append(self, record: AuditRecord) -> AuditRecord:
        existing = self._by_session[record.session_id]
        if any(r.seq_id == record.seq_id for r in existing):
            raise ValueError(f"Duplicate seq_id={record.seq_id} for session '{record.session_id}'.")
        existing.append(record)
        self._all.append(record)
        return record

    def list_by_session(self, session_id: str) -> list[AuditRecord]:
        return list(self._by_session.get(session_id, ()))

    def list_recent(self, limit: int = 50) -> list[AuditRecord]:
        return list(reversed(self._all[-limit:]))
