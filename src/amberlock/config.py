"""Declarative YAML configuration loader for AmberLock (env vars override YAML)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_REPO_URL = "https://github.com/DeepaprakashRajaram/amberlock.git"
DEFAULT_ALLOWED_S3_PREFIXES = ("internal-", "company-safe-")


@dataclass(frozen=True)
class AmberLockConfig:
    default_mode: str = "local"
    enforcement_mode: str = "enforce"
    allowed_s3_write_prefixes: tuple[str, ...] = DEFAULT_ALLOWED_S3_PREFIXES
    dynamic_tools_list_cloaking: bool = True
    control_plane_url: str = ""
    repo_url: str = DEFAULT_REPO_URL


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

    session_cfg = raw.get("session") if isinstance(raw.get("session"), dict) else {}
    yaml_cloaking = bool(session_cfg.get("dynamic_tools_list_cloaking", True))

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

    return AmberLockConfig(
        default_mode=default_mode,
        enforcement_mode=enforcement_mode,
        allowed_s3_write_prefixes=prefixes,
        dynamic_tools_list_cloaking=yaml_cloaking,
        control_plane_url=control_plane_url,
        repo_url=repo_url,
    )
