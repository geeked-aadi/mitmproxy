"""Per-site request parsers and synthetic reply/error builders."""

from proxy.adapters.base import SiteAdapter
from proxy.adapters.registry import AdapterRegistry

__all__ = ["AdapterRegistry", "SiteAdapter"]
