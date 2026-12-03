"""In-memory conversation and file tracking state for the edge proxy."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass(slots=True)
class PendingUpload:
    """Metadata stored between a cleared upload request and its upstream response."""

    request_id: str
    sha256: str
    site: str
    client_ip: str
    host: str


class ConversationState:
    """Tracks cleared upload SHA-256 <-> site file_id links and synthetic fake message IDs."""

    def __init__(self) -> None:
        self._pending_uploads: dict[str, PendingUpload] = {}
        self._hash_to_file_ids: dict[str, list[str]] = defaultdict(list)
        self._file_id_to_hash: dict[str, str] = {}
        # Keyed by (client_ip, site) -> set of fake/blocked message IDs
        self._fake_ids: dict[tuple[str, str], set[str]] = defaultdict(set)
        # Keyed by (client_ip, site) -> mapping fake_or_blocked_id -> prior real parent_id
        self._parent_rewrites: dict[tuple[str, str], dict[str, str | None]] = defaultdict(dict)

    def add_pending_upload(self, flow_id: str, pending: PendingUpload) -> None:
        """Record a cleared upload awaiting the site's upload response."""
        self._pending_uploads[flow_id] = pending

    def pop_pending_upload(self, flow_id: str) -> PendingUpload | None:
        """Pop and return the pending upload associated with a flow ID."""
        return self._pending_uploads.pop(flow_id, None)

    def record_file_link(self, sha256: str, file_id: str) -> None:
        """Associate a scanned file SHA-256 with the site-assigned file_id."""
        if file_id not in self._hash_to_file_ids[sha256]:
            self._hash_to_file_ids[sha256].append(file_id)
        self._file_id_to_hash[file_id] = sha256

    def get_file_ids_for_hash(self, sha256: str) -> list[str]:
        """Return all known site file_ids linked to a file SHA-256."""
        return list(self._hash_to_file_ids.get(sha256, ()))

    def get_hash_for_file_id(self, file_id: str) -> str | None:
        """Return the SHA-256 associated with a site file_id, if known."""
        return self._file_id_to_hash.get(file_id)

    def record_fake_ids(
        self,
        client_ip: str,
        site: str,
        fake_ids: list[str],
        prior_parent_id: str | None = None,
    ) -> None:
        """Record synthetic reply and blocked user message IDs and their real ancestor parent."""
        key = (client_ip, site)
        resolved_parent = self.resolve_real_parent(client_ip, site, prior_parent_id)
        for fid in fake_ids:
            if not fid:
                continue
            self._fake_ids[key].add(fid)
            self._parent_rewrites[key][fid] = resolved_parent

    def get_fake_ids(self, client_ip: str, site: str) -> set[str]:
        """Return a copy of all fake/blocked message IDs issued for (client_ip, site)."""
        return set(self._fake_ids.get((client_ip, site), set()))

    def resolve_real_parent(
        self,
        client_ip: str,
        site: str,
        candidate_parent_id: str | None,
    ) -> str | None:
        """Follow fake parent links backward until reaching a server-known message ID (or None)."""
        if candidate_parent_id is None:
            return None
        rewrites = self._parent_rewrites.get((client_ip, site), {})
        seen: set[str] = set()
        current: str | None = candidate_parent_id
        while current is not None and current in rewrites:
            if current in seen:
                return None
            seen.add(current)
            current = rewrites[current]
        return current
