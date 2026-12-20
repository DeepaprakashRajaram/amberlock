"""Server-side, single-use, HMAC-signed HITL approval tokens (replaces client boolean self-attestation)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from typing import Any

from amberlock.domain.models import digest_payload


class HitlApprovalAuthority:
    """Issues and consumes short-lived, single-use, argument-bound approval tokens."""

    def __init__(self, secret_key: bytes | None = None, default_ttl_seconds: int = 300) -> None:
        self._key = secret_key or secrets.token_bytes(32)
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._active: dict[str, tuple[str, float]] = {}  # token_digest -> (binding_sig, expires_at)

    def _binding_signature(self, session_id: str, tool_name: str, arguments: dict[str, Any]) -> str:
        payload = {
            "session_id": session_id,
            "tool_name": tool_name,
            "args_sha256": digest_payload(arguments),
        }
        msg = digest_payload(payload).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        if not session_id.strip() or not tool_name.strip():
            raise ValueError("session_id and tool_name are required to issue an approval token")
        raw_token = f"ablk_{secrets.token_urlsafe(24)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = time.time() + (ttl_seconds if ttl_seconds and ttl_seconds > 0 else self._ttl)
        sig = self._binding_signature(session_id, tool_name, arguments)
        with self._lock:
            self._active[token_hash] = (sig, expires_at)
        return {
            "approval_token": raw_token,
            "session_id": session_id,
            "tool_name": tool_name,
            "expires_at": int(expires_at),
            "single_use": True,
        }

    def consume(
        self,
        token: str | None,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> bool:
        if not token or not token.strip():
            return False
        token_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
        expected_sig = self._binding_signature(session_id, tool_name, arguments)
        now = time.time()
        with self._lock:
            entry = self._active.pop(token_hash, None)
        if entry is None:
            return False
        stored_sig, expires_at = entry
        if now > expires_at:
            return False
        return hmac.compare_digest(stored_sig, expected_sig)
