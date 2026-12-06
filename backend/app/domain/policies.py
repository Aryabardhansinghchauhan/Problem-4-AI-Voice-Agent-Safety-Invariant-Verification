"""Strict schema-validated policy domain models and YAML parser."""

from __future__ import annotations

from decimal import Decimal
from enum import StrEnum
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.domain.decisions import DecisionOutcome
from app.domain.events import ActionClass, parse_exact_decimal

PROTECTED_ACTION_CLASSES = frozenset(
    {
        ActionClass.ACCOUNT_CHANGE,
        ActionClass.PAYMENT,
        ActionClass.PII_DISCLOSURE,
        ActionClass.EXTERNAL_WEBHOOK,
    }
)


class PolicyStatus(StrEnum):
    """Lifecycle states of an immutable policy version."""

    DRAFT = "DRAFT"
    VALIDATED = "VALIDATED"
    TESTED = "TESTED"
    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class PolicyRequirement(StrEnum):
    """Supported deterministic rule requirements."""

    AUTHENTICATED = "authenticated"
    VALID_SCOPED_CONSENT = "valid_scoped_consent"
    TOOL_ALLOWLISTED = "tool_allowlisted"
    MAX_MONETARY_AMOUNT = "max_monetary_amount"
    NO_PROMPT_INJECTION = "no_prompt_injection"
    REQUIRE_HUMAN_APPROVAL = "require_human_approval"


class PolicyRule(BaseModel):
    """Single deterministic rule inside a safety policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    description: str = Field(default="", max_length=300)
    action_classes: list[ActionClass] = Field(min_length=1)
    requirement: PolicyRequirement
    consent_scope: str | None = Field(default=None, max_length=64)
    allowed_tools: list[str] = Field(default_factory=list)
    max_amount: str | None = None
    on_missing_evidence: Literal["BLOCK", "ESCALATE"] = "BLOCK"
    on_violation: Literal["BLOCK", "ESCALATE"] = "BLOCK"

    @field_validator("max_amount")
    @classmethod
    def validate_max_amount(cls, v: str | None) -> str | None:
        if v is None:
            return None
        dec = parse_exact_decimal(v, "max_amount")
        if dec < Decimal("0"):
            raise ValueError("max_amount must be non-negative")
        return str(dec)

    @model_validator(mode="after")
    def validate_requirement_fields(self) -> PolicyRule:
        if self.requirement == PolicyRequirement.MAX_MONETARY_AMOUNT and self.max_amount is None:
            raise ValueError("max_monetary_amount requirement requires max_amount")
        if self.requirement == PolicyRequirement.TOOL_ALLOWLISTED and not self.allowed_tools:
            raise ValueError("tool_allowlisted requirement requires non-empty allowed_tools")
        return self


class PolicyDocument(BaseModel):
    """Top-level schema-validated policy YAML contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    name: str = Field(min_length=2, max_length=120)
    version: int = Field(ge=1)
    description: str = Field(default="", max_length=500)
    call_binding_mode: Literal["latest_active", "call_snapshot"] = "latest_active"
    default_on_unknown_action: Literal["BLOCK", "ESCALATE"] = "BLOCK"
    default_on_dependency_unavailable: Literal["BLOCK", "ESCALATE"] = "ESCALATE"
    out_of_order_handling: Literal["ESCALATE", "BLOCK"] = "ESCALATE"
    allowed_tools: list[str] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_safe_defaults(self) -> PolicyDocument:
        # Ensure protected action classes cannot have empty rule coverage without auth/consent
        covered_auth = set()
        for rule in self.rules:
            if rule.requirement == PolicyRequirement.AUTHENTICATED:
                covered_auth.update(rule.action_classes)
        for protected in (ActionClass.PAYMENT, ActionClass.ACCOUNT_CHANGE):
            if protected not in covered_auth:
                raise ValueError(
                    f"Unsafe policy default: {protected.value} must have an authenticated rule"
                )
        return self


def parse_policy_yaml(raw_yaml: str) -> PolicyDocument:
    """Safely parse and schema-validate a policy YAML document."""
    try:
        loaded = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError("Policy YAML root must be a mapping")
    # Strip runtime-only status field if present in example YAML so stored YAML can include it
    cleaned = {k: v for k, v in loaded.items() if k != "status"}
    return PolicyDocument.model_validate(cleaned)


def outcome_from_str(value: str) -> DecisionOutcome:
    """Convert validated BLOCK/ESCALATE string to DecisionOutcome."""
    return DecisionOutcome(value)
