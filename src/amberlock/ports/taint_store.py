"""SessionTaint port storing monotonic CLEAN -> TAINTED_UNTRUSTED state."""

from __future__ import annotations

from typing import Protocol

from amberlock.domain.models import TaintState


class SessionTaintPort(Protocol):
    def get_taint(self, session_id: str) -> TaintState: ...
    def set_taint(self, session_id: str, new_state: TaintState) -> TaintState: ...
