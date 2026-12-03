"""Shared libraries owned by Agent C.

`blocklist_client` is the frozen interface consumed by the proxy. `audit_chain` and
`supabase_rest` are internal helpers shared by C's tools, sync worker and verifier.
"""

from shared.audit_chain import (
    GENESIS_HASH,
    ChainIssue,
    ChainReport,
    canonical_json,
    compute_audit_hash,
    verify_records,
)

__all__ = [
    "GENESIS_HASH",
    "ChainIssue",
    "ChainReport",
    "canonical_json",
    "compute_audit_hash",
    "verify_records",
]
