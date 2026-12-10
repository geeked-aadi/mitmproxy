"""Unit tests for KeyManager and Fernet MappingEncryptor (Milestone 3)."""

from cryptography.fernet import Fernet
import pytest

from security.encryption import MappingEncryptor
from security.key_manager import KeyManager


def test_encryption_decryption_round_trip() -> None:
    key = Fernet.generate_key()
    encryptor = MappingEncryptor(key)
    mapping = {"<PERSON_1>": "Rahul Sharma", "<PAN_1>": "ABCDE1234F"}

    ciphertext = encryptor.encrypt_mapping(mapping)
    assert isinstance(ciphertext, bytes)
    assert b"Rahul Sharma" not in ciphertext
    assert b"ABCDE1234F" not in ciphertext

    decrypted = encryptor.decrypt_mapping(ciphertext)
    assert decrypted == mapping


def test_missing_or_invalid_key_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TOKEN_VAULT_KEY", raising=False)
    with pytest.raises(RuntimeError):
        KeyManager.load_fernet_key()

    monkeypatch.setenv("TOKEN_VAULT_KEY", "not-a-valid-fernet-key")
    with pytest.raises(ValueError):
        KeyManager.load_fernet_key()


def test_corrupted_ciphertext_and_wrong_key_handling() -> None:
    key1 = Fernet.generate_key()
    key2 = Fernet.generate_key()
    enc1 = MappingEncryptor(key1)
    enc2 = MappingEncryptor(key2)

    ciphertext = enc1.encrypt_mapping({"<PAN_1>": "ABCDE1234F"})

    with pytest.raises(ValueError):
        enc2.decrypt_mapping(ciphertext)

    with pytest.raises(ValueError):
        enc1.decrypt_mapping(b"corrupted-ciphertext")
