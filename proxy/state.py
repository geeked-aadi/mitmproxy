"""In-memory conversation and file tracking state for the edge proxy."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from proxy.models import FileFault


@dataclass(slots=True)
class PendingUpload:
    """Metadata stored between an upload request and its upstream response."""

    request_id: str
    sha256: str
    site: str
    client_ip: str
    host: str
    file_id: str | None = None
    fault: FileFault | None = None


@dataclass(slots=True)
class PresignedUpload:
    """Metadata for a multi-step presigned upload URL issued by a site."""

    upload_url: str
    host: str
    path: str
    file_id: str | None = None
    file_name: str = "upload.bin"
    mime_type: str = "application/octet-stream"
    site: str = "chatgpt"
    client_ip: str = ""


class ConversationState:
    """Tracks upload SHA-256 <-> site file_id links, file faults, and fake message IDs."""

    def __init__(self) -> None:
        self._pending_uploads: dict[str, list[PendingUpload]] = {}
        self._presigned_uploads: dict[tuple[str, str], PresignedUpload] = {}
        self._presigned_hosts: set[str] = set()
        self._blocked_file_ids: set[str] = set()
        self._file_faults_by_id: dict[str, FileFault] = {}
        self._file_faults_by_sha: dict[str, FileFault] = {}
        self._unlinked_name_faults: dict[tuple[str, str, str], FileFault] = {}
        self._recent_cleared_uploads: dict[tuple[str, str], PendingUpload] = {}
        self._hash_to_file_ids: dict[str, list[str]] = defaultdict(list)
        self._file_id_to_hash: dict[str, str] = {}
        # Keyed by (client_ip, site) -> set of fake/blocked message IDs
        self._fake_ids: dict[tuple[str, str], set[str]] = defaultdict(set)
        # Keyed by (client_ip, site) -> mapping fake_or_blocked_id -> prior real parent_id
        self._parent_rewrites: dict[tuple[str, str], dict[str, str | None]] = defaultdict(dict)
        # Keyed by (client_ip, host, path) -> list of (block_id, offset, chunk_bytes)
        self._upload_chunks: dict[tuple[str, str, str], list[tuple[str, int | None, bytes]]] = defaultdict(list)
        # Keyed by (client_ip, host, path) -> (file_name, mime_type)
        self._upload_meta: dict[tuple[str, str, str], tuple[str, str]] = {}

    def add_pending_upload(self, flow_id: str, pending: PendingUpload) -> None:
        """Record an upload awaiting the site's upload response."""
        self._pending_uploads.setdefault(flow_id, []).append(pending)

    def add_pending_uploads(self, flow_id: str, pending_list: list[PendingUpload]) -> None:
        """Record one or more uploads awaiting the site's upload response."""
        if not pending_list:
            return
        self._pending_uploads.setdefault(flow_id, []).extend(pending_list)

    def pop_pending_upload(self, flow_id: str) -> PendingUpload | None:
        """Pop and return the first pending upload associated with a flow ID."""
        items = self._pending_uploads.pop(flow_id, None)
        return items[0] if items else None

    def pop_pending_uploads(self, flow_id: str) -> list[PendingUpload]:
        """Pop and return all pending uploads associated with a flow ID."""
        return self._pending_uploads.pop(flow_id, [])

    def has_pending_uploads(self, flow_id: str) -> bool:
        """Return True if the flow has pending uploads awaiting response inspection."""
        return bool(self._pending_uploads.get(flow_id))

    def register_presigned_upload(self, upload: PresignedUpload) -> None:
        """Register a presigned upload URL and allow TLS interception on its host."""
        host = upload.host.lower().split(":")[0].strip()
        if not host:
            return
        self._presigned_hosts.add(host)
        self._presigned_uploads[(host, upload.path)] = upload

    def is_presigned_host(self, host: str | None) -> bool:
        """Return True if host has an active presigned upload registered."""
        if not host:
            return False
        clean = host.lower().split(":")[0].strip()
        return clean in self._presigned_hosts

    def get_presigned_upload(self, host: str | None, path: str) -> PresignedUpload | None:
        """Look up a registered presigned upload by host and URL path."""
        if not host:
            return None
        clean = host.lower().split(":")[0].strip()
        return self._presigned_uploads.get((clean, path))

    def pop_presigned_upload(self, host: str | None, path: str) -> PresignedUpload | None:
        """Remove and return a registered presigned upload after completion."""
        if not host:
            return None
        clean = host.lower().split(":")[0].strip()
        return self._presigned_uploads.pop((clean, path), None)

    def mark_blocked_file(self, file_id: str, fault: FileFault | None = None) -> None:
        """Remember a site file_id whose upload content was blocked or faulty."""
        if not file_id:
            return
        self._blocked_file_ids.add(file_id)
        if fault is not None:
            stored = fault.model_copy(update={"file_id": file_id})
            self._file_faults_by_id[file_id] = stored
            if stored.sha256:
                self._file_faults_by_sha[stored.sha256] = stored

    def record_file_fault(self, file_id: str, fault: FileFault) -> None:
        """Associate a site file_id with its detailed upload fault."""
        self.mark_blocked_file(file_id, fault)

    def record_hash_fault(self, sha256: str, fault: FileFault) -> None:
        """Associate a file SHA-256 with its detailed upload fault."""
        if sha256:
            self._file_faults_by_sha[sha256] = fault

    def get_file_fault(self, file_id: str) -> FileFault | None:
        """Return the recorded FileFault for a site file_id, if any."""
        if not file_id:
            return None
        return self._file_faults_by_id.get(file_id)

    def get_hash_fault(self, sha256: str) -> FileFault | None:
        """Return the recorded FileFault for a file SHA-256, if any."""
        if not sha256:
            return None
        return self._file_faults_by_sha.get(sha256)

    def record_unlinked_name_fault(self, client_ip: str, site: str, fault: FileFault) -> None:
        """Store a fault keyed by (client_ip, site, file_name) when no file_id was issued."""
        if fault.file_name:
            self._unlinked_name_faults[(client_ip, site, fault.file_name)] = fault

    def get_unlinked_name_fault(self, client_ip: str, site: str, file_name: str) -> FileFault | None:
        """Look up an unlinked name-keyed FileFault for (client_ip, site, file_name)."""
        return self._unlinked_name_faults.get((client_ip, site, file_name))

    def get_unlinked_faults_for_client(self, client_ip: str, site: str) -> list[FileFault]:
        """Return all unlinked FileFaults recorded for (client_ip, site)."""
        return [
            fault
            for (cip, s, _fname), fault in self._unlinked_name_faults.items()
            if cip == client_ip and s == site
        ]

    def is_file_blocked(self, file_id: str) -> bool:
        """Return True if the given site file_id was blocked/faulty during upload scanning."""
        return bool(file_id) and (
            file_id in self._blocked_file_ids or file_id in self._file_faults_by_id
        )

    def record_recent_cleared_upload(self, client_ip: str, site: str, pending: PendingUpload) -> None:
        """Store the most recent upload per (client_ip, site) for late file_id linking."""
        self._recent_cleared_uploads[(client_ip, site)] = pending

    def get_recent_cleared_upload(self, client_ip: str, site: str) -> PendingUpload | None:
        """Return the most recent upload for (client_ip, site), if any."""
        return self._recent_cleared_uploads.get((client_ip, site))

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

    @staticmethod
    def _chunk_key(client_ip: str, host: str, path: str) -> tuple[str, str, str]:
        return (client_ip, host.lower().split(":")[0].strip(), path or "/")

    def record_upload_meta(
        self,
        client_ip: str,
        host: str,
        path: str,
        file_name: str,
        mime_type: str,
    ) -> None:
        """Remember filename/mime from an upload handshake for later finalization."""
        key = self._chunk_key(client_ip, host, path)
        self._upload_meta[key] = (file_name, mime_type)

    def get_upload_meta(
        self,
        client_ip: str,
        host: str,
        path: str,
    ) -> tuple[str, str] | None:
        """Return remembered (file_name, mime_type) for an upload key, if any."""
        return self._upload_meta.get(self._chunk_key(client_ip, host, path))

    def add_upload_chunk(
        self,
        client_ip: str,
        host: str,
        path: str,
        data: bytes,
        *,
        block_id: str = "",
        offset: int | None = None,
    ) -> None:
        """Buffer an upload chunk until the upload is finalized/committed."""
        key = self._chunk_key(client_ip, host, path)
        self._upload_chunks[key].append((block_id, offset, data))

    def has_upload_chunks(self, client_ip: str, host: str, path: str) -> bool:
        """Return True if any upload chunks are currently buffered for this upload key."""
        return bool(self._upload_chunks.get(self._chunk_key(client_ip, host, path)))

    def pop_reassembled_upload(
        self,
        client_ip: str,
        host: str,
        path: str,
        *,
        block_ids: list[str] | None = None,
    ) -> bytes:
        """Pop and reassemble all buffered chunks for an upload into complete bytes."""
        key = self._chunk_key(client_ip, host, path)
        chunks = self._upload_chunks.pop(key, [])
        self._upload_meta.pop(key, None)
        if not chunks:
            return b""

        if block_ids:
            by_id: dict[str, bytes] = {}
            for bid, _, data in chunks:
                if bid:
                    by_id[bid] = data
            ordered = [by_id[bid] for bid in block_ids if bid in by_id]
            if ordered:
                return b"".join(ordered)

        if any(off is not None for _, off, _ in chunks):
            by_offset: dict[int, bytes] = {}
            tail: list[bytes] = []
            for _, off, data in chunks:
                if off is not None:
                    by_offset[off] = data
                else:
                    tail.append(data)
            parts = [by_offset[off] for off in sorted(by_offset)]
            parts.extend(tail)
            return b"".join(parts)

        return b"".join(data for _, _, data in chunks)

