"""ToolRegistry port for approved MCP tool schemas (MCP-010 defense)."""

from __future__ import annotations

from typing import Protocol

from amberlock.domain.models import McpToolDefinition


class ToolRegistryPort(Protocol):
    def register(self, definition: McpToolDefinition) -> McpToolDefinition: ...
    def get(self, tool_name: str) -> McpToolDefinition | None: ...
    def list_all(self) -> list[McpToolDefinition]: ...
