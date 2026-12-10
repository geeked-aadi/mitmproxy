"""Shared in-memory DPDP consent state for pre_addon and post_addon."""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class HeldUpload:
    """Quarantined file upload containing PII, held locally until user confirms 'yes'."""

    temp_file_id: str
    site: str
    host: str
    client_ip: str
    file_name: str
    mime_type: str
    raw_bytes: bytes
    upload_url: str
    upload_method: str = "POST"
    upload_headers: dict[str, str] = field(default_factory=dict)
    multipart_field_name: str = "file"
    extra_form_fields: list[tuple[str, str]] = field(default_factory=list)
    is_presigned: bool = False
    presign_create_url: str | None = None
    presign_create_headers: dict[str, str] = field(default_factory=dict)
    presign_create_body: dict[str, Any] | None = None
    finalize_url: str | None = None
    finalize_headers: dict[str, str] = field(default_factory=dict)
    finalize_body: bytes | None = None
    scotty_start_url: str | None = None
    scotty_start_headers: dict[str, str] = field(default_factory=dict)
    entity_counts: dict[str, int] = field(default_factory=dict)
    entities: list[dict[str, Any]] = field(default_factory=list)
    masked_preview: str = ""
    reason: str = ""
    mask_mode: str = "MASK"
    upload_path: str = ""
    virtual_path: str = ""
    created_at: float = field(default_factory=time.monotonic)


@dataclass(slots=True)
class HeldPrompt:
    """Pending user prompt (and/or attached held uploads) awaiting 'yes' consent."""

    request_id: str
    client_ip: str
    site: str
    host: str
    conversation_id: str | None
    user_message_id: str | None
    parent_message_id: str | None
    prompt_text: str
    file_ids: list[str] = field(default_factory=list)
    held_uploads: list[HeldUpload] = field(default_factory=list)
    entity_counts: dict[str, int] = field(default_factory=dict)
    entities: list[dict[str, Any]] = field(default_factory=list)
    masked_preview: str = ""
    reason: str = ""
    mask_mode: str = "MASK"
    target_file_field: str | None = None
    created_at: float = field(default_factory=time.monotonic)


class DPDPProxyState:
    """Thread-safe/process-local state shared between DPDPPreAddon and DPDPPostAddon."""

    def __init__(self, ttl_s: float = 1800.0) -> None:
        self.ttl_s = ttl_s
        self._held_uploads: dict[str, HeldUpload] = {}
        self._held_prompts_by_conv: dict[tuple[str, str, str], HeldPrompt] = {}
        self._held_prompts_latest: dict[tuple[str, str], HeldPrompt] = {}
        self._presign_creates: dict[tuple[str, str], tuple[str, dict[str, str], dict[str, Any], float]] = {}
        self._scotty_starts: dict[tuple[str, str, str], tuple[str, dict[str, str], float]] = {}
        self._fake_ids: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._parent_rewrites: dict[tuple[str, str], dict[str, str | None]] = defaultdict(dict)

    def _evict_expired(self) -> None:
        now = time.monotonic()
        expired_uploads = [k for k, v in self._held_uploads.items() if now - v.created_at > self.ttl_s]
        for k in expired_uploads:
            self._held_uploads.pop(k, None)

        expired_conv = [k for k, v in self._held_prompts_by_conv.items() if now - v.created_at > self.ttl_s]
        for k in expired_conv:
            self._held_prompts_by_conv.pop(k, None)

        expired_latest = [k for k, v in self._held_prompts_latest.items() if now - v.created_at > self.ttl_s]
        for k in expired_latest:
            self._held_prompts_latest.pop(k, None)

    def add_held_upload(self, upload: HeldUpload) -> None:
        self._evict_expired()
        self._held_uploads[upload.temp_file_id] = upload

    def get_held_upload(self, file_id: str) -> HeldUpload | None:
        self._evict_expired()
        return self._held_uploads.get(file_id)

    def find_held_upload(
        self,
        file_id_or_path: str,
        *,
        client_ip: str | None = None,
        site: str | None = None,
    ) -> HeldUpload | None:
        """Resolve a HeldUpload by exact temp_file_id, virtual_path, or path segment."""
        self._evict_expired()
        if not file_id_or_path:
            return None
        direct = self._held_uploads.get(file_id_or_path)
        if direct is not None:
            return direct
        if "/" in file_id_or_path:
            for part in reversed(file_id_or_path.split("/")):
                if part:
                    cand = self._held_uploads.get(part)
                    if cand is not None:
                        return cand
        for hu in self._held_uploads.values():
            if client_ip is not None and hu.client_ip != client_ip:
                continue
            if site is not None and hu.site != site:
                continue
            if hu.virtual_path and hu.virtual_path == file_id_or_path:
                return hu
            if file_id_or_path == f"/mnt/user-data/uploads/{hu.file_name}":
                return hu
            if hu.file_name and hu.file_name == file_id_or_path:
                return hu
        return None

    def pop_held_upload(self, file_id: str) -> HeldUpload | None:
        return self._held_uploads.pop(file_id, None)

    def get_held_uploads_for_client(self, client_ip: str, site: str) -> list[HeldUpload]:
        self._evict_expired()
        return [
            hu
            for hu in self._held_uploads.values()
            if hu.client_ip == client_ip and hu.site == site
        ]

    def record_presign_create(
        self,
        client_ip: str,
        site: str,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
    ) -> None:
        self._presign_creates[(client_ip, site)] = (url, headers, body, time.monotonic())

    def get_presign_create(self, client_ip: str, site: str) -> tuple[str, dict[str, str], dict[str, Any]] | None:
        entry = self._presign_creates.get((client_ip, site))
        if not entry:
            return None
        return entry[0], dict(entry[1]), dict(entry[2])

    def record_scotty_start(
        self,
        client_ip: str,
        host: str,
        chunk_path: str,
        url: str,
        headers: dict[str, str],
    ) -> None:
        self._scotty_starts[(client_ip, host, chunk_path)] = (url, headers, time.monotonic())

    def pop_scotty_start(self, client_ip: str, host: str, chunk_path: str) -> tuple[str, dict[str, str]] | None:
        entry = self._scotty_starts.pop((client_ip, host, chunk_path), None)
        if not entry:
            return None
        return entry[0], dict(entry[1])

    def add_held_prompt(self, held: HeldPrompt) -> None:
        self._evict_expired()
        if held.conversation_id:
            self._held_prompts_by_conv[(held.client_ip, held.site, held.conversation_id)] = held
        self._held_prompts_latest[(held.client_ip, held.site)] = held

    def get_held_prompt(
        self,
        client_ip: str,
        site: str,
        conversation_id: str | None = None,
    ) -> HeldPrompt | None:
        self._evict_expired()
        if conversation_id:
            found = self._held_prompts_by_conv.get((client_ip, site, conversation_id))
            if found is not None:
                return found
        return self._held_prompts_latest.get((client_ip, site))

    def pop_held_prompt(
        self,
        client_ip: str,
        site: str,
        conversation_id: str | None = None,
    ) -> HeldPrompt | None:
        self._evict_expired()
        held: HeldPrompt | None = None
        if conversation_id:
            held = self._held_prompts_by_conv.pop((client_ip, site, conversation_id), None)
        latest = self._held_prompts_latest.get((client_ip, site))
        if held is None:
            held = self._held_prompts_latest.pop((client_ip, site), None)
            if held is not None and held.conversation_id:
                self._held_prompts_by_conv.pop((client_ip, site, held.conversation_id), None)
        elif latest is held:
            self._held_prompts_latest.pop((client_ip, site), None)
        return held

    def record_fake_ids(
        self,
        client_ip: str,
        site: str,
        fake_ids: list[str],
        prior_parent_id: str | None = None,
    ) -> None:
        key = (client_ip, site)
        resolved = self.resolve_real_parent(client_ip, site, prior_parent_id)
        for fid in fake_ids:
            if not fid:
                continue
            self._fake_ids[key].add(fid)
            self._parent_rewrites[key][fid] = resolved

    def get_fake_ids(self, client_ip: str, site: str) -> set[str]:
        return set(self._fake_ids.get((client_ip, site), set()))

    def resolve_real_parent(
        self,
        client_ip: str,
        site: str,
        candidate_parent_id: str | None,
    ) -> str | None:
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


SHARED_DPDP_STATE = DPDPProxyState()
