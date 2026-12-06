"""Safety decision domain models and precedence rules."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class DecisionOutcome(StrEnum):
    """Canonical safety gateway outputs."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


class DecisionCategory(StrEnum):
    """Distinguishes policy/invariant violations from system errors and unknown states."""

    COMPLIANT = "compliant"
    INVARIANT_VIOLATION = "invariant_violation"
    POLICY_VIOLATION = "policy_violation"
    UNKNOWN_STATE = "unknown_state"
    SYSTEM_ERROR = "system_error"
    DUPLICATE_REPLAY = "duplicate_replay"


class InvariantResult(BaseModel):
    """Result of evaluating a single deterministic invariant."""

    model_config = ConfigDict(frozen=True)

    invariant_id: str
    passed: bool
    recommended_outcome: DecisionOutcome = DecisionOutcome.ALLOW
    reason_code: str
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class RiskSignal(BaseModel):
    """Advisory risk signal from heuristic/classifier inspection."""

    model_config = ConfigDict(frozen=True)

    signal_id: str
    category: str
    severity: str
    score: float = Field(ge=0.0, le=1.0)
    summary: str
    advisory_only: bool = True


class SafetyDecisionResult(BaseModel):
    """Complete deterministic decision artifact produced by the safety engine."""

    model_config = ConfigDict(frozen=True)

    decision_id: UUID
    event_id: UUID
    action_id: str | None = None
    tenant_id: str
    call_id: UUID
    agent_id: str
    outcome: DecisionOutcome
    category: DecisionCategory
    reason_codes: list[str]
    violated_invariants: list[str]
    evaluated_invariants: list[str]
    invariant_results: list[InvariantResult]
    policy_id: str
    policy_version_id: UUID | None = None
    policy_version: int
    evaluated_at: datetime
    evaluation_duration_ms: float
    correlation_id: UUID
    evidence_refs: dict[str, Any] = Field(default_factory=dict)
    advisory_signals: list[RiskSignal] = Field(default_factory=list)
    engine_version: str
    is_duplicate_replay: bool = False
    summary: str


def combine_outcomes(outcomes: list[DecisionOutcome]) -> DecisionOutcome:
    """Apply strict safety precedence: BLOCK > ESCALATE > ALLOW."""
    if DecisionOutcome.BLOCK in outcomes:
        return DecisionOutcome.BLOCK
    if DecisionOutcome.ESCALATE in outcomes:
        return DecisionOutcome.ESCALATE
    return DecisionOutcome.ALLOW
