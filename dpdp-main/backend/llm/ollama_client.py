"""Local-only Ollama LLM client with loopback validation and disabled redirects."""

import logging
import os
from typing import Dict, Optional
from urllib.parse import urlparse

import httpx

from config import settings
from llm.base_provider import BaseLLMProvider
from llm.exceptions import (
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMModelUnavailableError,
    LLMNetworkError,
    LLMProviderError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)

logger = logging.getLogger("privacy_gateway.ollama")

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class OllamaClient(BaseLLMProvider):
    """Local Ollama REST client for sanitized prompts (zero external network calls)."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model_name: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
    ) -> None:
        raw_url = (
            base_url
            if base_url is not None
            else os.getenv("OLLAMA_BASE_URL", settings.ollama_base_url)
        ).strip()
        self.base_url = self._validate_loopback_url(raw_url)
        self.model_name = (
            model_name
            if model_name is not None
            else os.getenv("OLLAMA_MODEL", settings.ollama_model)
        ).strip() or "qwen2.5:1.5b"
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else float(os.getenv("OLLAMA_TIMEOUT_SECONDS", str(settings.ollama_timeout_seconds)))
        )
        logger.info(
            "OllamaClient configured | base_url=%s | model=%s",
            self.base_url,
            self.model_name,
        )

    @staticmethod
    def _validate_loopback_url(url: str) -> str:
        """Ensure Ollama base_url points strictly to a loopback host."""
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise LLMConfigurationError(
                "Invalid OLLAMA_BASE_URL scheme; only 'http' or 'https' on loopback is allowed."
            )
        hostname = (parsed.hostname or "").lower()
        if hostname not in _LOOPBACK_HOSTS:
            raise LLMConfigurationError(
                f"OLLAMA_BASE_URL must target a loopback address (127.0.0.1, localhost, or ::1); got '{hostname}'."
            )
        return url.rstrip("/")

    @property
    def provider_name(self) -> str:
        return "ollama"

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url and self.model_name)

    def generate_content(self, sanitized_prompt: str) -> str:
        """Send ONLY sanitized text to the local Ollama instance (redirects disabled)."""
        if not sanitized_prompt or not sanitized_prompt.strip():
            raise ValueError("Sanitized prompt must not be empty.")

        endpoint = f"{self.base_url}/api/generate"
        payload = {
            "model": self.model_name,
            "prompt": sanitized_prompt,
            "stream": False,
        }

        try:
            with httpx.Client(timeout=self.timeout_seconds, follow_redirects=False) as client:
                response = client.post(endpoint, json=payload)
        except httpx.TimeoutException as exc:
            logger.error("Ollama request timed out | model=%s", self.model_name)
            raise LLMTimeoutError("Local Ollama request timed out.") from exc
        except httpx.ConnectError as exc:
            logger.error("Cannot connect to local Ollama service | url=%s", self.base_url)
            raise LLMServiceUnavailableError(
                "Local Ollama service is unavailable. Ensure 'ollama serve' is running."
            ) from exc
        except httpx.HTTPError as exc:
            logger.error("HTTP transport error calling Ollama | err=%s", type(exc).__name__)
            raise LLMNetworkError("Local transport failure while contacting Ollama.") from exc

        if response.is_redirect:
            logger.error("Blocked unexpected HTTP redirect from Ollama endpoint")
            raise LLMProviderError("Blocked redirect from local Ollama endpoint.")

        if response.status_code == 404:
            logger.error("Ollama model unavailable | model=%s", self.model_name)
            raise LLMModelUnavailableError(
                f"Local Ollama model '{self.model_name}' is not installed. Run: ollama pull {self.model_name}"
            )
        if response.status_code >= 500:
            logger.error("Ollama server error | status_code=%d", response.status_code)
            raise LLMProviderError("Local Ollama server error occurred.")
        if response.status_code >= 400:
            logger.error("Ollama client error | status_code=%d", response.status_code)
            raise LLMProviderError(f"Local Ollama rejected request (HTTP {response.status_code}).")

        try:
            data = response.json()
        except ValueError as exc:
            raise LLMProviderError("Local Ollama returned malformed JSON.") from exc

        generated_text = data.get("response", "")
        if not isinstance(generated_text, str) or not generated_text.strip():
            logger.warning("Ollama returned an empty response | model=%s", self.model_name)
            raise LLMEmptyResponseError("Local Ollama returned an empty response.")

        return generated_text

    def list_models(self) -> list[str]:
        """Fetch list of all installed model tags from the local Ollama instance."""
        try:
            with httpx.Client(timeout=3.0, follow_redirects=False) as client:
                resp = client.get(f"{self.base_url}/api/tags")
            if resp.status_code == 200:
                raw_models = resp.json().get("models", [])
                return [m.get("name", "") for m in raw_models if m.get("name")]
            return []
        except Exception as exc:
            logger.warning("Failed to list Ollama models: %s", exc)
            return []

    def verify_model_available(self, target_model: Optional[str] = None) -> bool:
        """Verify whether target_model (or self.model_name) is available on the Ollama host."""
        chk_model = (target_model or self.model_name).strip().lower()
        installed = [m.lower() for m in self.list_models()]
        return any(chk_model in m or m.startswith(chk_model) for m in installed)

    def health_check(self) -> Dict[str, object]:
        """Probe local /api/tags without redirects to verify Ollama readiness."""
        try:
            with httpx.Client(timeout=3.0, follow_redirects=False) as client:
                resp = client.get(f"{self.base_url}/api/tags")
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                return {
                    "provider": self.provider_name,
                    "status": "active",
                    "model": self.model_name,
                    "model_installed": any(self.model_name in name for name in models),
                    "available_models": models,
                }
            return {
                "provider": self.provider_name,
                "status": "unavailable",
                "model": self.model_name,
            }
        except Exception:
            return {
                "provider": self.provider_name,
                "status": "unavailable",
                "model": self.model_name,
            }
