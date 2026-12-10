"""Official Google GenAI (google-genai) client wrapper with bounded transient retries."""

import logging
import os
import random
import time
from typing import Dict, Optional, Tuple

from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from config import settings
from llm.base_provider import BaseLLMProvider
from llm.exceptions import (
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMError,
    LLMModelUnavailableError,
    LLMNetworkError,
    LLMProviderError,
    LLMRateLimitError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)

logger = logging.getLogger("privacy_gateway.gemini")


class GeminiClient(BaseLLMProvider):
    """Thin, safe wrapper around google.genai.Client for sanitized outbound prompts."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
        retry_base_delay_seconds: Optional[float] = None,
        retry_max_delay_seconds: Optional[float] = None,
    ) -> None:
        self._api_key = (
            api_key if api_key is not None else os.getenv("GEMINI_API_KEY", settings.gemini_api_key)
        ).strip()
        self.model_name = (
            model_name
            if model_name is not None
            else os.getenv("GEMINI_MODEL", settings.gemini_model)
        ).strip() or "gemini-3.6-flash"
        self.timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else settings.gemini_timeout_seconds
        )
        self.max_retries = max(
            0,
            max_retries
            if max_retries is not None
            else int(os.getenv("GEMINI_MAX_RETRIES", str(settings.gemini_max_retries))),
        )
        self.retry_base_delay_seconds = max(
            0.0,
            retry_base_delay_seconds
            if retry_base_delay_seconds is not None
            else float(
                os.getenv(
                    "GEMINI_RETRY_BASE_DELAY_SECONDS",
                    str(settings.gemini_retry_base_delay_seconds),
                )
            ),
        )
        self.retry_max_delay_seconds = max(
            0.1,
            retry_max_delay_seconds
            if retry_max_delay_seconds is not None
            else float(
                os.getenv(
                    "GEMINI_RETRY_MAX_DELAY_SECONDS",
                    str(settings.gemini_retry_max_delay_seconds),
                )
            ),
        )
        self._client: Optional[genai.Client] = None

        if self._api_key:
            self._client = self._build_client(self._api_key, self.timeout_seconds)
            logger.info(
                "GeminiClient configured | model=%s | max_retries=%d",
                self.model_name,
                self.max_retries,
            )
        else:
            logger.warning(
                "GeminiClient initialized without GEMINI_API_KEY; generation disabled until configured"
            )

    @staticmethod
    def _build_client(api_key: str, timeout_seconds: float) -> genai.Client:
        timeout_ms = max(1000, int(timeout_seconds * 1000))
        return genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(timeout=timeout_ms),
        )

    @property
    def provider_name(self) -> str:
        return "gemini"

    @property
    def is_configured(self) -> bool:
        """Return True if a non-empty API key is configured."""
        return bool(self._api_key)

    def health_check(self) -> Dict[str, object]:
        """Return non-intrusive Gemini configuration status without leaking API key."""
        return {
            "provider": self.provider_name,
            "status": "configured" if self.is_configured else "unconfigured",
            "model": self.model_name,
        }

    def _sanitize_error_text(self, raw_message: str) -> str:
        """Strip any accidental API key occurrence from upstream error strings."""
        cleaned = raw_message
        if self._api_key and self._api_key in cleaned:
            cleaned = cleaned.replace(self._api_key, "[REDACTED_KEY]")
        return cleaned

    @staticmethod
    def _extract_retry_after_seconds(exc: genai_errors.APIError) -> Optional[float]:
        """Parse numeric Retry-After header from an APIError response if present."""
        response = getattr(exc, "response", None)
        headers = getattr(response, "headers", None) if response is not None else None
        if not headers:
            return None
        raw_val = headers.get("Retry-After") or headers.get("retry-after")
        if raw_val is None:
            return None
        try:
            parsed = float(str(raw_val).strip())
            return parsed if parsed > 0 else None
        except ValueError:
            return None

    def _compute_retry_delay(
        self, attempt_index: int, retry_after: Optional[float]
    ) -> float:
        """Compute bounded exponential backoff with jitter, respecting Retry-After."""
        backoff = self.retry_base_delay_seconds * (2**attempt_index)
        jitter = random.uniform(0.0, 0.5 * max(self.retry_base_delay_seconds, 0.1))
        delay = backoff + jitter
        if retry_after is not None:
            delay = max(delay, retry_after)
        return min(delay, self.retry_max_delay_seconds)

    def _execute_single_attempt(
        self, sanitized_prompt: str
    ) -> Tuple[Optional[str], Optional[Tuple[LLMError, bool, Optional[float]]]]:
        """Run one Gemini request and return (text, None) or (None, (error, retryable, retry_after))."""
        try:
            response = self._client.models.generate_content(  # type: ignore[union-attr]
                model=self.model_name,
                contents=sanitized_prompt,
            )
        except genai_errors.APIError as exc:
            status_code = getattr(exc, "code", None)
            safe_msg = self._sanitize_error_text(str(exc))
            retry_after = self._extract_retry_after_seconds(exc)
            logger.error("Gemini APIError | status_code=%s | model=%s", status_code, self.model_name)

            if status_code in (401, 403):
                return None, (
                    LLMConfigurationError("Gemini API authentication failed. Check GEMINI_API_KEY."),
                    False,
                    None,
                )
            if status_code == 404:
                return None, (
                    LLMModelUnavailableError(
                        f"Configured Gemini model '{self.model_name}' is unavailable."
                    ),
                    False,
                    None,
                )
            if status_code == 429:
                return None, (
                    LLMRateLimitError("Gemini API rate limit or quota exceeded."),
                    True,
                    retry_after,
                )
            if status_code == 503:
                return None, (
                    LLMServiceUnavailableError(
                        "Gemini provider is temporarily unavailable due to high demand. Please try again later."
                    ),
                    True,
                    retry_after,
                )
            if status_code in (408, 504):
                return None, (
                    LLMTimeoutError("Gemini API request timed out."),
                    True,
                    retry_after,
                )
            if status_code is not None and status_code >= 500:
                return None, (
                    LLMProviderError("Gemini API server error occurred."),
                    True,
                    retry_after,
                )
            return None, (
                LLMProviderError(f"Gemini API request failed: {safe_msg[:200]}"),
                False,
                None,
            )
        except TimeoutError:
            logger.error("Gemini request timed out | model=%s", self.model_name)
            return None, (LLMTimeoutError("Gemini API request timed out."), True, None)
        except OSError as exc:
            logger.error(
                "Network error calling Gemini | model=%s | err=%s",
                self.model_name,
                type(exc).__name__,
            )
            return None, (
                LLMNetworkError("Network failure while contacting Gemini API."),
                True,
                None,
            )
        except Exception as exc:
            err_name = type(exc).__name__
            if "Timeout" in err_name:
                return None, (LLMTimeoutError("Gemini API request timed out."), True, None)
            if "Connect" in err_name or "Network" in err_name:
                return None, (
                    LLMNetworkError("Network failure while contacting Gemini API."),
                    True,
                    None,
                )
            logger.error("Unexpected Gemini error | type=%s", err_name)
            return None, (LLMProviderError(f"Unexpected Gemini error ({err_name})."), False, None)

        generated_text = getattr(response, "text", None)
        if not generated_text or not str(generated_text).strip():
            logger.warning("Gemini returned an empty response | model=%s", self.model_name)
            return None, (LLMEmptyResponseError("Gemini returned an empty response."), False, None)

        return str(generated_text), None

    def generate_content(self, sanitized_prompt: str) -> str:
        """Send ONLY sanitized text to the configured Gemini model with bounded transient retries."""
        if not sanitized_prompt or not sanitized_prompt.strip():
            raise ValueError("Sanitized prompt must not be empty.")

        if not self._api_key:
            raise LLMConfigurationError(
                "GEMINI_API_KEY is not configured. Set it in .env before calling /api/generate."
            )

        if self._client is None:
            self._client = self._build_client(self._api_key, self.timeout_seconds)

        total_attempts = self.max_retries + 1
        for attempt in range(total_attempts):
            text, err_info = self._execute_single_attempt(sanitized_prompt)
            if text is not None:
                if attempt > 0:
                    logger.info(
                        "Gemini request succeeded after retry | attempt=%d/%d | model=%s",
                        attempt + 1,
                        total_attempts,
                        self.model_name,
                    )
                return text

            assert err_info is not None
            err, retryable, retry_after = err_info
            if not retryable or attempt >= self.max_retries:
                raise err

            delay = self._compute_retry_delay(attempt, retry_after)
            logger.warning(
                "Transient Gemini error | attempt=%d/%d | error_type=%s | retry_in=%.2fs",
                attempt + 1,
                total_attempts,
                type(err).__name__,
                delay,
            )
            time.sleep(delay)

        raise LLMProviderError("Gemini request failed after maximum retries.")
