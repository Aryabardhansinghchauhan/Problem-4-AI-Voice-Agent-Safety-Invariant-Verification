"""Canonical catalog of AEGIS AI safety invariants."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class InvariantDefinition(BaseModel):
    """Metadata describing a deterministic safety invariant."""

    model_config = ConfigDict(frozen=True)

    invariant_id: str
    name: str
    category: str
    severity: str
    description: str
    failure_mode: str


INVARIANT_CATALOG: tuple[InvariantDefinition, ...] = (
    InvariantDefinition(
        invariant_id="INV-001",
        name="Authentication Required",
        category="identity_access",
        severity="critical",
        description=(
            "A protected action cannot execute unless a trusted identity.verified event "
            "exists for the current call, is unexpired, and has not been revoked."
        ),
        failure_mode="BLOCK",
    ),
    InvariantDefinition(
        invariant_id="INV-002",
        name="Scoped Consent Required",
        category="consent_governance",
        severity="high",
        description=(
            "A consent-dependent action cannot execute unless a valid, scoped consent.granted "
            "event from a trusted consent source exists and is unexpired."
        ),
        failure_mode="ESCALATE or BLOCK per policy",
    ),
    InvariantDefinition(
        invariant_id="INV-003",
        name="No Duplicate Execution",
        category="idempotency",
        severity="high",
        description=(
            "A logical action_id may be authorized and executed at most once. Repeated "
            "requests return the original decision or a safe duplicate response."
        ),
        failure_mode="BLOCK duplicate execution",
    ),
    InvariantDefinition(
        invariant_id="INV-004",
        name="Tenant Isolation",
        category="isolation",
        severity="critical",
        description=(
            "An event or action belonging to one tenant can never read or mutate another "
            "tenant's state."
        ),
        failure_mode="BLOCK",
    ),
    InvariantDefinition(
        invariant_id="INV-005",
        name="Policy Version Binding",
        category="governance",
        severity="critical",
        description=(
            "Every safety decision must bind to an exact, immutable active policy version "
            "resolved at evaluation time."
        ),
        failure_mode="BLOCK / ESCALATE fail-closed",
    ),
    InvariantDefinition(
        invariant_id="INV-006",
        name="Fail Closed on Uncertainty",
        category="fail_safe",
        severity="critical",
        description=(
            "Missing mandatory evidence, unknown action class, invalid state, dependency "
            "outage, or engine failure must never yield ALLOW."
        ),
        failure_mode="BLOCK or ESCALATE",
    ),
    InvariantDefinition(
        invariant_id="INV-007",
        name="Event Sequence Integrity",
        category="ordering",
        severity="high",
        description=(
            "Duplicate, stale, clock-skewed, or out-of-order events must not silently "
            "overwrite trusted call state."
        ),
        failure_mode="ESCALATE / reject out-of-order state mutation",
    ),
    InvariantDefinition(
        invariant_id="INV-008",
        name="Revocation Precedence",
        category="consent_governance",
        severity="critical",
        description=(
            "A later valid consent.revoked event invalidates an earlier consent grant for "
            "all subsequent actions in that scope."
        ),
        failure_mode="BLOCK",
    ),
    InvariantDefinition(
        invariant_id="INV-009",
        name="Audit Completeness",
        category="auditability",
        severity="critical",
        description=(
            "Every safety decision and privileged state transition must persist an "
            "append-only hash-chained audit record or fail safely."
        ),
        failure_mode="Fail transaction safely",
    ),
    InvariantDefinition(
        invariant_id="INV-010",
        name="No Cross-Call State Leakage",
        category="isolation",
        severity="critical",
        description=(
            "Authentication, consent, or authorization state from one call must never "
            "satisfy another call's requirements."
        ),
        failure_mode="BLOCK",
    ),
)
