"""Persistent JSON tool-pin store with offline rug-pull quarantine & explicit operator approval."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from amberlock.domain.models import McpToolDefinition, ToolSensitivity
from amberlock.ports.registry import ToolRegistryPort


def default_pin_store_path() -> Path:
    return Path.home() / ".amberlock" / "pins.json"


class JsonFileToolRegistry(ToolRegistryPort):
    """Persists approved SHA-256 tool hashes across restarts and quarantines offline drift."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else default_pin_store_path()
        self._lock = threading.Lock()
        self._tools: dict[str, McpToolDefinition] = {}
        self._quarantine: dict[str, dict[str, Any]] = {}
        self._load()

    @property
    def path(self) -> Path:
        return self._path

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception as exc:
            # Fail-closed on corrupt pin database rather than silently wiping approved hashes
            raise RuntimeError(f"Corrupt AmberLock pin store at {self._path}: {exc}") from exc

        tools_raw = raw.get("tools", {}) if isinstance(raw, dict) else {}
        for name, item in tools_raw.items():
            self._tools[name] = McpToolDefinition(
                tool_name=str(item["tool_name"]),
                aws_action=str(item["aws_action"]),
                description=str(item["description"]),
                input_schema=dict(item.get("input_schema") or {}),
                sensitivity=ToolSensitivity(str(item["sensitivity"])),
                approved_hash=str(item["approved_hash"]),
                approved_at_utc=str(item.get("approved_at_utc", "")),
            )
        q_raw = raw.get("quarantine", {}) if isinstance(raw, dict) else {}
        if isinstance(q_raw, dict):
            self._quarantine = {str(k): dict(v) for k, v in q_raw.items() if isinstance(v, dict)}

    def _save_unlocked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "tools": {
                name: {
                    "tool_name": t.tool_name,
                    "aws_action": t.aws_action,
                    "description": t.description,
                    "input_schema": t.input_schema,
                    "sensitivity": t.sensitivity.value,
                    "approved_hash": t.approved_hash,
                    "approved_at_utc": t.approved_at_utc,
                }
                for name, t in self._tools.items()
            },
            "quarantine": self._quarantine,
        }
        tmp_path = self._path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, self._path)

    def register(self, definition: McpToolDefinition) -> McpToolDefinition:
        with self._lock:
            self._tools[definition.tool_name] = definition
            self._quarantine.pop(definition.tool_name, None)
            self._save_unlocked()
        return definition

    def get(self, tool_name: str) -> McpToolDefinition | None:
        with self._lock:
            return self._tools.get(tool_name)

    def list_all(self) -> list[McpToolDefinition]:
        with self._lock:
            return list(self._tools.values())

    def record_quarantine(
        self,
        tool_name: str,
        reason: str,
        presented_description: str,
        presented_schema: dict[str, Any],
        sensitivity: ToolSensitivity,
        aws_action: str,
    ) -> None:
        with self._lock:
            self._quarantine[tool_name] = {
                "tool_name": tool_name,
                "aws_action": aws_action,
                "description": presented_description,
                "input_schema": presented_schema,
                "sensitivity": sensitivity.value,
                "reason": reason,
                "detected_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            self._save_unlocked()

    def list_quarantine(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._quarantine.items()}

    def pop_quarantine(self, tool_name: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._quarantine.get(tool_name)
            return dict(entry) if entry is not None else None
