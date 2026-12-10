"""Unit tests for InMemoryTokenVault and MappingManager (Milestone 3)."""

import time

from cryptography.fernet import Fernet
import pytest

from security.encryption import MappingEncryptor
from security.secure_storage import InMemoryTokenVault
from tokenization.mapping_manager import MappingManager


def test_vault_stores_only_ciphertext_and_isolates_requests() -> None:
    key = Fernet.generate_key()
    encryptor = MappingEncryptor(key)
    vault = InMemoryTokenVault(default_ttl_seconds=60)
    manager = MappingManager(encryptor=encryptor, vault=vault)

    manager.store_mapping("req-1", {"<PERSON_1>": "Rahul Sharma"})
    manager.store_mapping("req-2", {"<PERSON_1>": "Priya Nair"})

    raw_record_1 = vault.get("req-1")
    assert b"Rahul Sharma" not in raw_record_1.ciphertext
    assert manager.retrieve_mapping("req-1") == {"<PERSON_1>": "Rahul Sharma"}
    assert manager.retrieve_mapping("req-2") == {"<PERSON_1>": "Priya Nair"}

    with pytest.raises(KeyError):
        manager.retrieve_mapping("unknown-req")


def test_vault_expiration_and_deletion() -> None:
    key = Fernet.generate_key()
    manager = MappingManager(
        encryptor=MappingEncryptor(key),
        vault=InMemoryTokenVault(default_ttl_seconds=1),
    )

    manager.store_mapping("req-expire", {"<PAN_1>": "ABCDE1234F"}, ttl_seconds=1)
    time.sleep(1.15)
    with pytest.raises(KeyError):
        manager.retrieve_mapping("req-expire")

    manager.store_mapping("req-del", {"<PAN_1>": "ZZZZZ9999A"}, ttl_seconds=60)
    assert manager.delete_mapping("req-del") is True
    assert manager.delete_mapping("req-del") is False
    with pytest.raises(KeyError):
        manager.retrieve_mapping("req-del")
