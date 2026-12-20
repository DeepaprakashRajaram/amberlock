"""ProtectedAwsTools port executing sandboxed or live AWS service actions."""

from __future__ import annotations

from typing import Any, Protocol


class ProtectedAwsToolsPort(Protocol):
    def invoke(self, tool_name: str, arguments: dict[str, Any]) -> Any: ...
