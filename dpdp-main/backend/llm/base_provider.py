"""Common abstract provider interface for external (Gemini) and local (Ollama) LLMs."""

from abc import ABC, abstractmethod
from typing import Dict


class BaseLLMProvider(ABC):
    """Common interface implemented by all sanitized-prompt LLM providers."""

    model_name: str

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Return canonical provider identifier (e.g., 'gemini' or 'ollama')."""

    @property
    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if the provider has valid configuration to accept requests."""

    @abstractmethod
    def generate_content(self, sanitized_prompt: str) -> str:
        """Generate a response from an already-sanitized prompt."""

    @abstractmethod
    def health_check(self) -> Dict[str, object]:
        """Return provider readiness metadata without exposing secrets."""
