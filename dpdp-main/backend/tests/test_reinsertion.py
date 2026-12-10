"""Unit and API integration tests for local placeholder reinsertion (Milestone 6)."""

import logging
import time
from unittest.mock import MagicMock

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import pytest

from llm.llm_service import LLMService, OutboundAuditStore
import main
from main import app
from security.encryption import MappingEncryptor
from security.secure_storage import InMemoryTokenVault
from tests.conftest import authenticate_test_client
from tokenization.mapping_manager import MappingManager
from tokenization.reinsertion import PlaceholderReinserter


def _make_manager(ttl_seconds: int = 60) -> tuple[MappingManager, InMemoryTokenVault, bytes]:
    key = Fernet.generate_key()
    vault = InMemoryTokenVault(default_ttl_seconds=ttl_seconds)
    manager = MappingManager(encryptor=MappingEncryptor(key), vault=vault)
    return manager, vault, key


def test_reinsert_single_repeated_and_reordered_placeholders() -> None:
    manager, _, _ = _make_manager()
    manager.store_mapping(
        "req-1",
        {
            "<PERSON_1>": "Rahul Sharma",
            "<PAN_1>": "ABCDE1234F",
            "<EMAIL_1>": "rahul@example.com",
        },
    )
    llm_output = (
        "PAN <PAN_1> belongs to <PERSON_1>. "
        "We sent confirmation to <EMAIL_1> for <PERSON_1>."
    )
    res = PlaceholderReinserter().reinsert(llm_output, "req-1", manager)

    assert res.restored_text == (
        "PAN ABCDE1234F belongs to Rahul Sharma. "
        "We sent confirmation to rahul@example.com for Rahul Sharma."
    )
    assert res.restored_count == 4
    assert res.unknown_count == 0
    assert res.reinsertion_status == "completed"


def test_reinsert_missing_unknown_and_malformed_placeholders() -> None:
    manager, _, _ = _make_manager()
    manager.store_mapping("req-2", {"<PERSON_1>": "Priya Nair", "<PAN_1>": "ZZZZZ9999A"})

    # <PAN_1> is missing from output; <LOCATION_99> is unknown; <PERSON_1 and PERSON_1 are malformed
    llm_output = "Hello <PERSON_1>, note <LOCATION_99>, malformed <PERSON_1 and PERSON_1."
    res = PlaceholderReinserter().reinsert(llm_output, "req-2", manager)

    assert res.restored_text == "Hello Priya Nair, note <LOCATION_99>, malformed <PERSON_1 and PERSON_1."
    assert res.restored_count == 1
    assert res.unknown_count == 1
    assert res.unknown_placeholders == ("<LOCATION_99>",)
    assert res.reinsertion_status == "partial"


def test_reinsert_single_pass_prevents_double_replacement() -> None:
    manager, _, _ = _make_manager()
    # Original value itself contains a placeholder-like string
    manager.store_mapping(
        "req-3",
        {
            "<PERSON_1>": "Rahul <PAN_1>",
            "<PAN_1>": "ABCDE1234F",
        },
    )
    llm_output = "User: <PERSON_1>, PAN: <PAN_1>."
    res = PlaceholderReinserter().reinsert(llm_output, "req-3", manager)

    # Single-pass must NOT replace <PAN_1> inside the restored <PERSON_1> value
    assert res.restored_text == "User: Rahul <PAN_1>, PAN: ABCDE1234F."
    assert res.restored_count == 2


def test_reinsert_expired_unknown_and_cross_request_isolation() -> None:
    manager, _, _ = _make_manager(ttl_seconds=1)
    manager.store_mapping("req-a", {"<PERSON_1>": "Rahul Sharma"}, ttl_seconds=60)
    manager.store_mapping("req-b", {"<PERSON_1>": "Priya Nair"}, ttl_seconds=60)
    manager.store_mapping("req-exp", {"<PERSON_1>": "Expired User"}, ttl_seconds=1)

    reinserter = PlaceholderReinserter()
    assert reinserter.reinsert("Hi <PERSON_1>", "req-a", manager).restored_text == "Hi Rahul Sharma"
    assert reinserter.reinsert("Hi <PERSON_1>", "req-b", manager).restored_text == "Hi Priya Nair"

    with pytest.raises(KeyError):
        reinserter.reinsert("Hi <PERSON_1>", "unknown-req", manager)

    time.sleep(1.15)
    with pytest.raises(KeyError):
        reinserter.reinsert("Hi <PERSON_1>", "req-exp", manager)


def test_reinsert_decryption_failure_and_empty_response() -> None:
    manager, vault, _ = _make_manager()
    vault.store("req-corrupt", b"not-valid-fernet-ciphertext")

    reinserter = PlaceholderReinserter()
    with pytest.raises(ValueError):
        reinserter.reinsert("Hi <PERSON_1>", "req-corrupt", manager)

    manager.store_mapping("req-empty", {"<PERSON_1>": "Rahul Sharma"})
    with pytest.raises(ValueError):
        reinserter.reinsert("   ", "req-empty", manager)


def test_generate_endpoint_restores_placeholders_locally_for_both_providers(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for provider_name, model_name in (("gemini", "gemini-3.6-flash"), ("ollama", "qwen2.5:1.5b")):
        mock_client = MagicMock()
        mock_client.provider_name = provider_name
        mock_client.model_name = model_name
        mock_client.is_configured = True
        mock_client.generate_content = MagicMock(
            return_value="Hello <PERSON_1>, your PAN <PAN_1> is noted."
        )

        with TestClient(app) as client:
            authenticate_test_client(client, role="ADMIN")
            monkeypatch.setattr(
                main,
                "_llm_service",
                LLMService(client=mock_client, audit_store=OutboundAuditStore()),
            )
            with caplog.at_level(logging.INFO, logger="privacy_gateway"):
                response = client.post(
                    "/api/generate",
                    json={"text": "My name is Rahul Sharma. My PAN is ABCDE1234F."},
                )

        assert response.status_code == 200
        payload = response.json()
        assert payload["provider"] == provider_name
        assert payload["sanitized_prompt"] == "My name is <PERSON_1>. My PAN is <PAN_1>."
        # Backward-compatible raw LLM output still has placeholders
        assert payload["gemini_response"] == "Hello <PERSON_1>, your PAN <PAN_1> is noted."
        # Restored response has original PII restored locally
        assert payload["restored_response"] == "Hello Rahul Sharma, your PAN ABCDE1234F is noted."
        assert payload["reinsertion_status"] == "completed"
        assert payload["restored_entity_count"] == 2

        # Outbound LLM call received ONLY sanitized text
        mock_client.generate_content.assert_called_once_with(
            "My name is <PERSON_1>. My PAN is <PAN_1>."
        )
        # Logs must never contain decrypted PII
        assert "Rahul Sharma" not in caplog.text
        assert "ABCDE1234F" not in caplog.text
