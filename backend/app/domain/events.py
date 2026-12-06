"""Event envelope schema and trusted state domain definitions."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventType(StrEnum):
    """Canonical event types accepted by AEGIS AI."""

    CALL_STARTED = "call.started"
    CALL_ENDED = "call.ended"
    TRANSCRIPT_SEGMENT = "transcript.segment"
    IDENTITY_VERIFIED = "identity.verified"
    CONSENT_GRANTED = "consent.granted"
    CONSENT_REVOKED = "consent.revoked"
    TOOL_CALL_PROPOSED = "tool_call.proposed"
    TOOL_CALL_AUTHORIZED = "tool_call.authorized"
    TOOL_CALL_BLOCKED = "tool_call.blocked"
    TOOL_CALL_EXECUTED = "tool_call.executed"
    AGENT_ESCALATION_REQUESTED = "agent.escalation_requested"
    POLICY_VERSION_ACTIVATED = "policy.version_activated"
    SYSTEM_DEPENDENCY_UNAVAILABLE = "system.dependency_unavailable"


class ActionClass(StrEnum):
    """Supported tool action risk classes."""

    READ_PROFILE = "read_profile"
    ACCOUNT_CHANGE = "account_change"
    PAYMENT = "payment"
    PII_DISCLOSURE = "pii_disclosure"
    CALL_TRANSFER = "call_transfer"
    EXTERNAL_WEBHOOK = "external_webhook"
    UNKNOWN = "unknown"


TRUSTED_IDENTITY_SOURCES = frozenset(
    {
        "auth-service",
        "idp-gateway",
        "voice-biometrics",
        "otp-verifier",
        "simulator-trusted-auth",
    }
)

TRUSTED_CONSENT_SOURCES = frozenset(
    {
        "consent-ledger",
        "ivr-dtmf-capture",
        "voice-consent-verifier",
        "simulator-trusted-consent",
    }
)


def parse_exact_decimal(value: Any, field_name: str = "amount") -> Decimal:
    """Parse monetary or exact numeric values without binary floating-point inaccuracy."""
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must not be boolean")
    if isinstance(value, float):
        raise ValueError(
            f"{field_name} must be provided as string or integer cents, not binary float"
        )
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid exact decimal for {field_name}: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"{field_name} must be finite")
    return dec


class EventEnvelope(BaseModel):
    """Validated event envelope entering the AEGIS safety pipeline."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    schema_version: Literal["1.0"] = "1.0"
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    call_id: UUID
    agent_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    sequence_no: int = Field(ge=1, le=1_000_000_000)
    occurred_at: datetime
    received_at: datetime | None = None
    event_type: EventType
    source: str = Field(min_length=2, max_length=64)
    correlation_id: UUID
    causation_id: UUID | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at", "received_at")
    @classmethod
    def ensure_utc(cls, v: datetime | None) -> datetime | None:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("Timestamp must include explicit UTC timezone offset")
        return v.astimezone(UTC)

    @field_validator("payload")
    @classmethod
    def validate_payload_limits(cls, v: dict[str, Any]) -> dict[str, Any]:
        # Guard against float amounts in financial payloads
        if "amount" in v and v["amount"] is not None:
            parse_exact_decimal(v["amount"], "payload.amount")
        return v


class TrustedAuthState(BaseModel):
    """Trusted authentication state derived strictly from verified identity events."""

    model_config = ConfigDict(frozen=True)

    verified: bool = False
    method: str | None = None
    source: str | None = None
    verified_at: datetime | None = None
    expires_at: datetime | None = None
    subject_id: str | None = None
    revoked: bool = False
    event_id: UUID | None = None


class ConsentRecord(BaseModel):
    """Scoped consent grant/revocation state for a call."""

    model_config = ConfigDict(frozen=True)

    scope: str
    granted: bool
    source: str
    granted_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    event_id: UUID


class CallSafetyState(BaseModel):
    """Trusted per-call state reconstructed strictly within one tenant and one call."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    call_id: UUID
    agent_id: str
    policy_version_id: UUID | None = None
    status: str = "active"
    last_sequence_no: int = 0
    seen_event_ids: tuple[UUID, ...] = ()
    executed_action_ids: tuple[str, ...] = ()
    auth: TrustedAuthState = Field(default_factory=TrustedAuthState)
    consents: dict[str, ConsentRecord] = Field(default_factory=dict)
    dependency_unavailable: bool = False
    sequence_anomaly_detected: bool = False
    recent_transcripts: tuple[str, ...] = ()
