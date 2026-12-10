"""Explicit LLM provider factory (no automatic provider switching)."""

import os
from typing import Optional

from config import settings
from llm.base_provider import BaseLLMProvider
from llm.exceptions import LLMConfigurationError
from llm.gemini_client import GeminiClient
from llm.ollama_client import OllamaClient


def create_llm_provider(
    provider_name: Optional[str] = None,
    model_name: Optional[str] = None,
) -> BaseLLMProvider:
    """Instantiate ONLY the explicitly configured LLM provider ('gemini' or 'ollama') with optional model override."""
    selected = (
        provider_name
        if provider_name is not None
        else os.getenv("LLM_PROVIDER", settings.llm_provider)
    ).strip().lower()

    if selected == "gemini":
        target_model = (
            model_name.strip()
            if model_name and model_name.strip()
            else os.getenv("GEMINI_MODEL", settings.gemini_model)
        )
        return GeminiClient(
            model_name=target_model,
            timeout_seconds=float(
                os.getenv("GEMINI_TIMEOUT_SECONDS", str(settings.gemini_timeout_seconds))
            ),
        )

    if selected == "ollama":
        target_model = (
            model_name.strip()
            if model_name and model_name.strip()
            else os.getenv("OLLAMA_MODEL", settings.ollama_model)
        )
        return OllamaClient(
            base_url=os.getenv("OLLAMA_BASE_URL", settings.ollama_base_url),
            model_name=target_model,
            timeout_seconds=float(
                os.getenv("OLLAMA_TIMEOUT_SECONDS", str(settings.ollama_timeout_seconds))
            ),
        )

    raise LLMConfigurationError(
        f"Unsupported LLM_PROVIDER '{selected}'. Allowed values: 'gemini', 'ollama'."
    )
