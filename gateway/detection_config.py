"""Configuration for Agent C components (detection, extract, policy).

Reads the ``detection``, ``extract``, and ``policy`` sections from ``gateway.yaml``
when present (via ``GATEWAY_CONFIG_PATH`` or repo-root ``gateway.yaml``), applying
environment-variable overrides and safe Server Edition defaults.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GATEWAY_YAML = REPO_ROOT / "gateway.yaml"


@dataclass(slots=True)
class DetectionSectionConfig:
    model_dir: str = "models/deberta-v3-base-prompt-injection/onnx"
    secondary_model_dir: str = ""
    max_seq_len: int = 512
    coarse_window_tokens: int = 400
    coarse_overlap_tokens: int = 64
    fine_window_tokens: int = 96
    fine_overlap_tokens: int = 24
    uncertain_low: float = 0.35
    max_windows_per_request: int = 256
    inference_batch_size: int = 32
    inference_timeout_s: float = 10.0
    window_cache_max_entries: int = 16384
    history_cache_max_entries: int = 4096
    tier2_min_score: float = 0.4
    stability_min_score: float = 0.5
    stability_max_drop: float = 0.35
    drilldown_min_score: float = 0.5
    # Aggregation weights/thresholds (calibrated on tune split, chosen on held-out)
    aggregation_mode: Literal["length_aware", "max", "topk_mean"] = "length_aware"
    agg_topk: int = 3
    agg_isolated_spike_cap: float = 0.65


@dataclass(slots=True)
class ExtractSectionConfig:
    tesseract_cmd: str = ""
    temp_dir: str = ""
    max_file_bytes: int = 10 * 1024 * 1024
    max_archive_total_bytes: int = 25 * 1024 * 1024
    max_archive_depth: int = 3
    max_archive_entries: int = 100
    max_decode_depth: int = 3
    max_decoded_chars: int = 512 * 1024
    ocr_max_pages: int = 10


@dataclass(slots=True)
class PolicySectionConfig:
    mode: Literal["MONITOR", "ENFORCE"] = "MONITOR"
    prompt_flag_mode: Literal["warn_and_forward", "block"] = "warn_and_forward"
    file_flag_mode: Literal["block", "warn_and_forward"] = "block"
    prompt_fail_policy: Literal["open", "flag", "closed"] = "open"
    file_fail_policy: Literal["closed", "open"] = "closed"
    short_input_max_tokens: int = 12
    unscored_language_policy: Literal["flag", "allow", "block"] = "flag"
    block_threshold: float = 0.7
    flag_threshold: float = 0.5
    tier1_confirm_threshold: float = 0.7
    calibration_path: str = ""


@dataclass(slots=True)
class DetectionConfig:
    detection: DetectionSectionConfig = field(default_factory=DetectionSectionConfig)
    extract: ExtractSectionConfig = field(default_factory=ExtractSectionConfig)
    policy: PolicySectionConfig = field(default_factory=PolicySectionConfig)


def _apply_dict(obj: Any, data: dict[str, Any] | None) -> None:
    if not isinstance(data, dict):
        return
    for key, val in data.items():
        if hasattr(obj, key) and val is not None:
            current = getattr(obj, key)
            if isinstance(current, bool):
                setattr(obj, key, bool(val))
            elif isinstance(current, int):
                setattr(obj, key, int(val))
            elif isinstance(current, float):
                setattr(obj, key, float(val))
            else:
                setattr(obj, key, str(val))


def load_detection_config(yaml_path: str | Path | None = None) -> DetectionConfig:
    """Load Agent C sections from ``gateway.yaml`` (if found) + environment overrides."""
    cfg = DetectionConfig()
    candidate = (
        Path(yaml_path)
        if yaml_path is not None
        else Path(os.getenv("GATEWAY_CONFIG") or os.getenv("GATEWAY_CONFIG_PATH") or str(DEFAULT_GATEWAY_YAML))
    )
    if candidate.is_file():
        try:
            raw = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            if isinstance(raw, dict):
                det = raw.get("detection")
                if isinstance(det, dict):
                    _apply_dict(cfg.detection, det)
                    # Map gateway/config.py canonical keys if provided.
                    if "tier1_window_tokens" in det:
                        cfg.detection.coarse_window_tokens = int(det["tier1_window_tokens"])
                    if "tier1_overlap_tokens" in det:
                        cfg.detection.coarse_overlap_tokens = int(det["tier1_overlap_tokens"])
                    if "tier2_window_tokens" in det:
                        cfg.detection.fine_window_tokens = int(det["tier2_window_tokens"])
                    if "tier2_overlap_tokens" in det:
                        cfg.detection.fine_overlap_tokens = int(det["tier2_overlap_tokens"])
                    if "short_input_max_tokens" in det:
                        cfg.policy.short_input_max_tokens = int(det["short_input_max_tokens"])
                _apply_dict(cfg.extract, raw.get("extract"))
                _apply_dict(cfg.policy, raw.get("policy"))
        except Exception:
            pass

    # Environment overrides preserve compatibility with existing env configuration.
    if env_dir := os.getenv("DEBERTA_ONNX_DIR", "").strip():
        cfg.detection.model_dir = env_dir
    if env_sec := os.getenv("DEBERTA_SECONDARY_ONNX_DIR", "").strip():
        cfg.detection.secondary_model_dir = env_sec
    if env_budget := os.getenv("MAX_WINDOWS_PER_REQUEST", "").strip():
        try:
            cfg.detection.max_windows_per_request = max(1, int(env_budget))
        except ValueError:
            pass
    if env_tess := os.getenv("TESSERACT_CMD", "").strip():
        cfg.extract.tesseract_cmd = env_tess
    if env_tmp := os.getenv("GATEWAY_TEMP_DIR", "").strip():
        cfg.extract.temp_dir = env_tmp
    if env_max_file := os.getenv("GATEWAY_MAX_FILE_BYTES", "").strip():
        try:
            cfg.extract.max_file_bytes = max(1024, int(env_max_file))
        except ValueError:
            pass
    if env_mode := os.getenv("GATEWAY_MODE", "").strip().upper():
        if env_mode in ("MONITOR", "ENFORCE"):
            cfg.policy.mode = env_mode  # type: ignore[assignment]
    if env_pfm := os.getenv("PROMPT_FLAG_MODE", "").strip().lower():
        if env_pfm in ("warn_and_forward", "block"):
            cfg.policy.prompt_flag_mode = env_pfm  # type: ignore[assignment]
    if env_ffm := (os.getenv("FILE_FLAG_MODE") or os.getenv("FLAG_MODE") or "").strip().lower():
        if env_ffm in ("block", "warn_and_forward"):
            cfg.policy.file_flag_mode = env_ffm  # type: ignore[assignment]
    if env_short := os.getenv("SHORT_INPUT_MAX_TOKENS", "").strip():
        try:
            cfg.policy.short_input_max_tokens = max(0, int(env_short))
        except ValueError:
            pass
    if env_lang := os.getenv("UNSCORED_LANGUAGE_POLICY", "").strip().lower():
        if env_lang in ("flag", "allow", "block"):
            cfg.policy.unscored_language_policy = env_lang  # type: ignore[assignment]
    return cfg
