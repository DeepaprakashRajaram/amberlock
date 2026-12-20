"""Declarative YAML configuration loader for AmberLock (env vars override YAML)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_REPO_URL = "https://github.com/DeepaprakashRajaram/amberlock.git"
DEFAULT_ALLOWED_S3_PREFIXES = ("internal-", "company-safe-")
DEFAULT_BLOCKED_PATH_PATTERNS = (
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".env",
    "/etc/passwd",
    "/etc/shadow",
    "windows/system32/config",
)


@dataclass(frozen=True)
class AmberLockConfig:
    default_mode: str = "local"
    enforcement_mode: str = "enforce"
    allowed_s3_write_prefixes: tuple[str, ...] = DEFAULT_ALLOWED_S3_PREFIXES
    blocked_path_patterns: tuple[str, ...] = DEFAULT_BLOCKED_PATH_PATTERNS
    workspace_root: str = ""
    dynamic_tools_list_cloaking: bool = True
    control_plane_url: str = ""
    admin_token: str = ""
    repo_url: str = DEFAULT_REPO_URL
    pin_store_path: str = ""
    max_tool_output_chars: int = 16000
    fail_closed: bool = True
    cedar_file: str = "policies/amberlock.cedar"
    tool_sensitivity_overrides: dict[str, str] = field(default_factory=dict)


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def load_config(config_path: Path | None = None) -> AmberLockConfig:
    """Loads amberlock.yaml if present and applies AMBERLOCK_* environment overrides."""
    path = config_path or (Path(__file__).resolve().parents[2] / "amberlock.yaml")
    raw: dict[str, Any] = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw = loaded

    scoping = raw.get("argument_scoping") if isinstance(raw.get("argument_scoping"), dict) else {}
    prefixes_raw = scoping.get("allowed_s3_write_prefixes")
    yaml_prefixes = (
        tuple(str(p) for p in prefixes_raw if str(p).strip())
        if isinstance(prefixes_raw, list) and prefixes_raw
        else DEFAULT_ALLOWED_S3_PREFIXES
    )
    blocked_raw = scoping.get("blocked_path_patterns")
    yaml_blocked = (
        tuple(str(p).lower() for p in blocked_raw if str(p).strip())
        if isinstance(blocked_raw, list) and blocked_raw
        else DEFAULT_BLOCKED_PATH_PATTERNS
    )

    session_cfg = raw.get("session") if isinstance(raw.get("session"), dict) else {}
    yaml_cloaking = bool(session_cfg.get("dynamic_tools_list_cloaking", True))
    if "AMBERLOCK_DYNAMIC_CLOAKING" in os.environ:
        yaml_cloaking = os.getenv("AMBERLOCK_DYNAMIC_CLOAKING", "true").strip().lower() not in {
            "0",
            "false",
            "no",
        }

    policy_cfg = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
    cedar_file = str(policy_cfg.get("cedar_file", "policies/amberlock.cedar")).strip()
    fail_closed = bool(policy_cfg.get("fail_closed", True))

    overrides: dict[str, str] = {}
    tools_raw = raw.get("tools")
    if isinstance(tools_raw, list):
        for entry in tools_raw:
            if isinstance(entry, dict) and entry.get("name") and entry.get("sensitivity"):
                overrides[str(entry["name"]).strip()] = str(entry["sensitivity"]).strip().upper()

    env_prefixes = os.getenv("AMBERLOCK_ALLOWED_S3_PREFIXES", "").strip()
    prefixes = (
        tuple(p.strip() for p in env_prefixes.split(",") if p.strip())
        if env_prefixes
        else yaml_prefixes
    )

    default_mode = os.getenv("AMBERLOCK_MODE", str(raw.get("default_mode", "local"))).strip().lower()
    if default_mode not in {"local", "aws"}:
        default_mode = "local"

    enforcement_mode = (
        os.getenv("AMBERLOCK_ENFORCEMENT_MODE", str(raw.get("enforcement_mode", "enforce"))).strip().lower()
    )
    if enforcement_mode not in {"enforce", "audit"}:
        enforcement_mode = "enforce"

    repo_url = os.getenv("AMBERLOCK_REPO_URL", DEFAULT_REPO_URL).strip() or DEFAULT_REPO_URL
    control_plane_url = os.getenv("AMBERLOCK_CONTROL_PLANE_URL", "").strip()
    admin_token = os.getenv("AMBERLOCK_ADMIN_TOKEN", "").strip()
    workspace_root = os.getenv("AMBERLOCK_WORKSPACE_ROOT", str(scoping.get("workspace_root", ""))).strip()
    pin_store_path = os.getenv("AMBERLOCK_PIN_STORE_PATH", str(raw.get("pin_store_path", ""))).strip()
    yaml_max_out = int(raw.get("max_tool_output_chars", 16000))
    max_output = _parse_int_env("AMBERLOCK_MAX_TOOL_OUTPUT_CHARS", yaml_max_out)

    return AmberLockConfig(
        default_mode=default_mode,
        enforcement_mode=enforcement_mode,
        allowed_s3_write_prefixes=prefixes,
        blocked_path_patterns=yaml_blocked,
        workspace_root=workspace_root,
        dynamic_tools_list_cloaking=yaml_cloaking,
        control_plane_url=control_plane_url,
        admin_token=admin_token,
        repo_url=repo_url,
        pin_store_path=pin_store_path,
        max_tool_output_chars=max_output,
        fail_closed=fail_closed,
        cedar_file=cedar_file,
        tool_sensitivity_overrides=overrides,
    )
