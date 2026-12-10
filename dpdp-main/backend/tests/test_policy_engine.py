"""Unit tests for PolicyLoader, PolicyEngine, and unified MASK/TOKENIZE span transformation (Milestone 8)."""

from pathlib import Path

import pytest

from policy.policy_engine import PolicyEngine
from policy.policy_loader import PolicyConfigurationError, load_policy_config
from policy.policy_models import PolicyPurpose
from schemas.detection_schema import DetectedEntity
from tokenization.reinsertion import PlaceholderReinserter
from tokenization.tokenizer import PIITokenizer


def _entity(entity_type: str, text: str, start: int, end: int) -> DetectedEntity:
    return DetectedEntity(
        entity_type=entity_type,
        text=text,
        value=text,
        start=start,
        end=end,
        confidence=0.95,
        source="Presidio",
    )


def test_policy_loader_version_and_invalid_config_errors(tmp_path: Path) -> None:
    cfg = load_policy_config()
    assert cfg.policy_version == "2026.11.1"
    assert cfg.purposes[PolicyPurpose.KYC].mapping_ttl_seconds == 300
    assert cfg.purposes[PolicyPurpose.LOAN_PROCESSING].mapping_ttl_seconds == 600

    with pytest.raises(PolicyConfigurationError):
        load_policy_config(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        load_policy_config(bad_json)

    bad_action = tmp_path / "bad_action.json"
    bad_action.write_text(
        '{"policy_version": "1.0", "purposes": {"GENERAL": {"mapping_ttl_seconds": 60, "rules": {"PAN": "IGNORE"}}}}',
        encoding="utf-8",
    )
    with pytest.raises(PolicyConfigurationError):
        load_policy_config(bad_action)


def test_policy_actions_tokenize_mask_block_default_deny_and_unknown_entity() -> None:
    cfg = load_policy_config()
    engine = PolicyEngine(config=cfg, allow_raw_pii_to_llm=False)

    # LOAN_PROCESSING: PERSON=TOKENIZE, AADHAAR=MASK, PAN=TOKENIZE
    res_loan = engine.evaluate(
        [
            _entity("PERSON", "Rahul Sharma", 0, 12),
            _entity("AADHAAR", "1234-5678-9012", 13, 27),
            _entity("PAN", "ABCDE1234F", 28, 38),
        ],
        purpose="LOAN_PROCESSING",
    )
    assert res_loan.blocked is False
    assert res_loan.policy_decision == "MIXED"
    assert res_loan.policy_actions == {"PERSON": "TOKENIZE", "AADHAAR": "MASK", "PAN": "TOKENIZE"}
    assert res_loan.mapping_ttl_seconds == 600

    # CUSTOMER_SUPPORT: AADHAAR and PAN are BLOCK
    res_block = engine.evaluate(
        [_entity("AADHAAR", "1234-5678-9012", 0, 14)],
        purpose="CUSTOMER_SUPPORT",
    )
    assert res_block.blocked is True
    assert res_block.policy_decision == "BLOCK"
    assert res_block.blocked_entity_types == ("AADHAAR",)

    # Default-deny for unlisted / unknown entity types
    res_unknown = engine.evaluate(
        [_entity("UNKNOWN_CUSTOM_ID", "XYZ999", 0, 6)],
        purpose="GENERAL",
    )
    assert res_unknown.blocked is True
    assert res_unknown.policy_decision == "BLOCK"
    assert res_unknown.blocked_entity_types == ("UNKNOWN_CUSTOM_ID",)


def test_allow_disabled_by_default_and_enabled_explicitly() -> None:
    cfg = load_policy_config()
    loc = [_entity("LOCATION", "Bengaluru", 0, 9)]

    # Default: ALLOW_RAW_PII_TO_LLM=false -> LOCATION: ALLOW in CUSTOMER_SUPPORT is blocked
    engine_default = PolicyEngine(config=cfg, allow_raw_pii_to_llm=False)
    res_default = engine_default.evaluate(loc, purpose="CUSTOMER_SUPPORT")
    assert res_default.blocked is True
    assert res_default.policy_decision == "BLOCK"

    # Explicit: ALLOW_RAW_PII_TO_LLM=true -> LOCATION: ALLOW permitted and tracked
    engine_explicit = PolicyEngine(config=cfg, allow_raw_pii_to_llm=True)
    res_explicit = engine_explicit.evaluate(loc, purpose="CUSTOMER_SUPPORT")
    assert res_explicit.blocked is False
    assert res_explicit.policy_decision == "ALLOW"
    assert res_explicit.raw_pii_allowed_entities == ("LOCATION",)


def test_unified_mask_and_tokenize_and_masked_never_restored() -> None:
    text = "Aadhaar: 1234-5678-9012 and PAN: ABCDE1234F."
    entities = [
        _entity("AADHAAR", "1234-5678-9012", 9, 23),
        _entity("PAN", "ABCDE1234F", 33, 43),
    ]
    tok = PIITokenizer().tokenize(text, entities, entity_actions=["MASK", "TOKENIZE"])

    assert tok.sanitized_text == "Aadhaar: [MASKED_AADHAAR] and PAN: <PAN_1>."
    assert tok.placeholder_to_original == {"<PAN_1>": "ABCDE1234F"}
    assert "[MASKED_AADHAAR]" not in tok.placeholder_to_original

    # Simulated LLM response repeating both markers
    llm_reply = "Received [MASKED_AADHAAR] and <PAN_1>."
    restored = PlaceholderReinserter.reinsert_from_mapping(llm_reply, tok.placeholder_to_original)
    assert restored.restored_text == "Received [MASKED_AADHAAR] and ABCDE1234F."
    assert "1234-5678-9012" not in restored.restored_text
