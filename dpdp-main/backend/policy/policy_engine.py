"""Privacy Policy Engine evaluating detected entities before tokenization and LLM calls."""

import logging
import os
from typing import Dict, List, Optional, Union

from config import settings
from policy.policy_models import (
    PolicyAction,
    PolicyConfig,
    PolicyEvaluationResult,
    PolicyPurpose,
)
from schemas.detection_schema import DetectedEntity

logger = logging.getLogger("privacy_gateway.policy_engine")

BUSINESS_FIELD_ENTITIES = frozenset({"LOAN_AMOUNT", "ANNUAL_INCOME"})


class PolicyViolationError(PermissionError):
    """Raised when one or more detected entities violate the active purpose policy."""

    def __init__(
        self,
        purpose: str,
        policy_version: str,
        blocked_entity_types: List[str],
    ) -> None:
        self.purpose = purpose
        self.policy_version = policy_version
        self.blocked_entity_types = sorted(set(blocked_entity_types))
        types_str = ", ".join(self.blocked_entity_types)
        super().__init__(
            f"Request blocked by privacy policy (version={policy_version}, purpose={purpose}) "
            f"for entity type(s): {types_str}."
        )


class PolicyEngine:
    """Evaluates detected PII entities against versioned purpose-based rules."""

    def __init__(
        self,
        config: PolicyConfig,
        allow_raw_pii_to_llm: Optional[bool] = None,
    ) -> None:
        self.config = config
        self._allow_raw_override = allow_raw_pii_to_llm

    @property
    def allow_raw_pii_to_llm(self) -> bool:
        if self._allow_raw_override is not None:
            return self._allow_raw_override
        env_val = os.getenv("ALLOW_RAW_PII_TO_LLM")
        if env_val is not None:
            return env_val.strip().lower() == "true"
        return settings.allow_raw_pii_to_llm

    @property
    def policy_version(self) -> str:
        return self.config.policy_version

    def update_config(self, new_config: PolicyConfig) -> None:
        """Dynamically refresh in-memory policy configuration without restarting."""
        self.config = new_config
        logger.info(
            "PolicyEngine configuration refreshed | version=%s | purposes=%d",
            new_config.policy_version,
            len(new_config.purposes),
        )

    def evaluate(
        self,
        entities: List[DetectedEntity],
        purpose: Union[PolicyPurpose, str] = PolicyPurpose.GENERAL,
    ) -> PolicyEvaluationResult:
        """Evaluate detected entities for a given purpose with default-deny fail-closed rules."""
        purpose_code = purpose.value if isinstance(purpose, PolicyPurpose) else str(purpose).strip().upper()
        if purpose_code not in self.config.purposes:
            allowed_list = sorted(self.config.purposes.keys())
            raise ValueError(
                f"Unsupported policy purpose '{purpose}'. "
                f"Allowed: {', '.join(allowed_list)}"
            )

        purpose_policy = self.config.purposes[purpose_code]
        ttl = purpose_policy.mapping_ttl_seconds
        rules = purpose_policy.rules

        per_entity_actions: List[str] = []
        action_summary: Dict[str, str] = {}
        blocked_types: List[str] = []
        raw_allowed_types: List[str] = []

        for entity in entities:
            etype = entity.entity_type.strip().upper()
            if etype in BUSINESS_FIELD_ENTITIES:
                configured_action = rules.get(etype, PolicyAction.ALLOW)
            else:
                configured_action = rules.get(etype, self.config.default_action)

            # Security invariant: ALLOW for raw PII is disabled unless ALLOW_RAW_PII_TO_LLM=true
            if configured_action == PolicyAction.ALLOW and etype not in BUSINESS_FIELD_ENTITIES and not self.allow_raw_pii_to_llm:
                effective_action = PolicyAction.BLOCK
            else:
                effective_action = configured_action

            per_entity_actions.append(effective_action.value)
            action_summary[etype] = effective_action.value

            if effective_action == PolicyAction.BLOCK:
                blocked_types.append(etype)
            elif effective_action == PolicyAction.ALLOW:
                raw_allowed_types.append(etype)

        blocked = len(blocked_types) > 0
        if blocked:
            decision = "BLOCK"
        elif not per_entity_actions:
            decision = "NO_PII"
        else:
            unique_actions = set(per_entity_actions)
            decision = next(iter(unique_actions)) if len(unique_actions) == 1 else "MIXED"

        logger.info(
            "Policy evaluated | version=%s | purpose=%s | decision=%s | entity_types=%s",
            self.config.policy_version,
            purpose_code,
            decision,
            ",".join(sorted(action_summary.keys())) or "none",
        )

        return PolicyEvaluationResult(
            policy_version=self.config.policy_version,
            policy_purpose=purpose_code,
            policy_decision=decision,
            policy_actions=action_summary,
            entity_action_by_index=tuple(per_entity_actions),
            blocked=blocked,
            blocked_entity_types=tuple(sorted(set(blocked_types))),
            mapping_ttl_seconds=ttl,
            raw_pii_allowed_entities=tuple(sorted(set(raw_allowed_types))),
        )

    def evaluate_for_enterprise(
        self,
        entities: List[DetectedEntity],
        enterprise_permissions: Optional[Dict[str, str]] = None,
        purpose: Union[PolicyPurpose, str] = PolicyPurpose.GENERAL,
    ) -> PolicyEvaluationResult:
        """Evaluate detected entities using global policy rules and tenant-approved permission overrides.
        
        If an enterprise does not have custom approved permissions for a purpose, the gateway
        falls back to standard policy rules for that purpose rather than blocking with
        PURPOSE_ACCESS_UNAPPROVED.
        """
        purpose_code = purpose.value if isinstance(purpose, PolicyPurpose) else str(purpose).strip().upper()
        if purpose_code not in self.config.purposes:
            allowed_list = sorted(self.config.purposes.keys())
            raise ValueError(
                f"Unsupported policy purpose '{purpose}'. "
                f"Allowed: {', '.join(allowed_list)}"
            )

        purpose_policy = self.config.purposes[purpose_code]
        ttl = purpose_policy.mapping_ttl_seconds
        rules = purpose_policy.rules

        normalized_perms = {
            k.strip().upper(): v.strip().upper() for k, v in (enterprise_permissions or {}).items()
        }

        per_entity_actions: List[str] = []
        action_summary: Dict[str, str] = {}
        blocked_types: List[str] = []
        raw_allowed_types: List[str] = []

        for entity in entities:
            etype = entity.entity_type.strip().upper()
            if etype in BUSINESS_FIELD_ENTITIES:
                global_action = rules.get(etype, PolicyAction.ALLOW)
            else:
                global_action = rules.get(etype, self.config.default_action)
            approved_raw = normalized_perms.get(etype)

            if approved_raw is None:
                effective_action = global_action
            else:
                try:
                    approved_action = PolicyAction(approved_raw)
                except ValueError:
                    approved_action = PolicyAction.BLOCK

                if etype in BUSINESS_FIELD_ENTITIES:
                    # Business fields are non-PII unless explicitly BLOCKed in global rules
                    if rules.get(etype) == PolicyAction.BLOCK:
                        effective_action = PolicyAction.BLOCK
                    else:
                        effective_action = approved_action
                else:
                    # Global BLOCK cannot be overridden by enterprise permissions
                    if global_action == PolicyAction.BLOCK:
                        effective_action = PolicyAction.BLOCK
                    elif approved_action == PolicyAction.ALLOW and not self.allow_raw_pii_to_llm:
                        effective_action = PolicyAction.BLOCK
                    else:
                        effective_action = approved_action

            # Security invariant: Raw PII cannot be ALLOWed to LLM unless explicitly enabled in configuration
            if effective_action == PolicyAction.ALLOW and etype not in BUSINESS_FIELD_ENTITIES and not self.allow_raw_pii_to_llm:
                effective_action = PolicyAction.BLOCK

            per_entity_actions.append(effective_action.value)
            action_summary[etype] = effective_action.value

            if effective_action == PolicyAction.BLOCK:
                blocked_types.append(etype)
            elif effective_action == PolicyAction.ALLOW and etype not in BUSINESS_FIELD_ENTITIES:
                raw_allowed_types.append(etype)

        blocked = len(blocked_types) > 0
        if blocked:
            decision = "BLOCK"
        elif not per_entity_actions:
            decision = "NO_PII"
        else:
            unique_actions = set(per_entity_actions)
            decision = next(iter(unique_actions)) if len(unique_actions) == 1 else "MIXED"

        logger.info(
            "Enterprise policy evaluated | version=%s | purpose=%s | decision=%s | entity_types=%s",
            self.config.policy_version,
            purpose_code,
            decision,
            ",".join(sorted(action_summary.keys())) or "none",
        )

        return PolicyEvaluationResult(
            policy_version=self.config.policy_version,
            policy_purpose=purpose_code,
            policy_decision=decision,
            policy_actions=action_summary,
            entity_action_by_index=tuple(per_entity_actions),
            blocked=blocked,
            blocked_entity_types=tuple(sorted(set(blocked_types))),
            mapping_ttl_seconds=ttl,
            raw_pii_allowed_entities=tuple(sorted(set(raw_allowed_types))),
        )
