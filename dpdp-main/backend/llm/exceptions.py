"""Safe, sanitized exceptions for Gemini LLM integration."""


class LLMError(RuntimeError):
    """Base exception for LLM service errors (never includes API keys or PII)."""


class LLMConfigurationError(LLMError):
    """Raised when GEMINI_API_KEY is missing or invalid."""


class LLMModelUnavailableError(LLMError):
    """Raised when the configured Gemini model is unavailable."""


class LLMRateLimitError(LLMError):
    """Raised when Gemini rate limits or quotas are exceeded."""


class LLMServiceUnavailableError(LLMError):
    """Raised when Gemini provider returns HTTP 503 Service Unavailable."""


class LLMTimeoutError(LLMError):
    """Raised when a Gemini API request times out."""


class LLMNetworkError(LLMError):
    """Raised when a network or connection error occurs while calling Gemini."""


class LLMEmptyResponseError(LLMError):
    """Raised when Gemini returns an empty or whitespace-only response."""


class LLMProviderError(LLMError):
    """Raised for unexpected Gemini server or API errors."""
