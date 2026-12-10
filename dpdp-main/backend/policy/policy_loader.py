"""Strict loader and validator for JSON privacy policy files (fail-closed)."""

import json
import logging
from pathlib import Path
from typing import Optional, Union

from pydantic import ValidationError

from config import BACKEND_DIR, settings
from policy.policy_models import PolicyConfig

logger = logging.getLogger("privacy_gateway.policy_loader")


class PolicyConfigurationError(RuntimeError):
    """Raised when policy configuration is missing, malformed, or invalid."""


def resolve_policy_path(policy_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve policy JSON path relative to backend/ if not absolute."""
    raw = policy_path if policy_path is not None else settings.policy_file_path
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path


def load_policy_config(policy_path: Optional[Union[str, Path]] = None) -> PolicyConfig:
    """Load and strictly validate PolicyConfig; never silently fall back to permissive rules."""
    resolved = resolve_policy_path(policy_path)
    if not resolved.exists() or not resolved.is_file():
        raise PolicyConfigurationError(f"Policy configuration file not found: {resolved}")

    try:
        raw_text = resolved.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyConfigurationError(
            f"Failed to parse policy configuration JSON ({type(exc).__name__})."
        ) from exc

    try:
        config = PolicyConfig.model_validate(data)
    except ValidationError as exc:
        raise PolicyConfigurationError(
            f"Invalid policy configuration schema: {exc.error_count()} validation error(s)."
        ) from exc

    logger.info(
        "Policy configuration loaded | version=%s | default_action=%s | purposes=%d",
        config.policy_version,
        config.default_action.value,
        len(config.purposes),
    )
    return config
