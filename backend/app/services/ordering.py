"""Call safety state reconstruction and sequence-integrity updater."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.database.models import CallModel, EventModel
from app.domain.events import (
    TRUSTED_CONSENT_SOURCES,
    TRUSTED_IDENTITY_SOURCES,
    CallSafetyState,
    ConsentRecord,
    EventEnvelope,
    EventType,
    TrustedAuthState,
)


def _parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    dt = datetime.fromisoformat(val)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def build_call_safety_state(
    db: Session, *, call: CallModel
) -> CallSafetyState:
    """Reconstruct CallSafetyState strictly from persisted state for this call only."""
    prior_events = db.execute(
        select(EventModel.event_id, EventModel.event_type, EventModel.payload_redacted)
        .where(EventModel.tenant_id == call.tenant_id, EventModel.call_id == call.call_id)
        .order_by(EventModel.sequence_no.asc())
    ).all()

    seen_ids = tuple(UUID(row.event_id) for row in prior_events)
    executed_actions = tuple(
        str(row.payload_redacted.get("action_id"))
        for row in prior_events
        if row.event_type in (EventType.TOOL_CALL_AUTHORIZED.value, EventType.TOOL_CALL_EXECUTED.value)
        and row.payload_redacted.get("action_id")
    )
    recent_transcripts = tuple(
        str(row.payload_redacted.get("text"))
        for row in prior_events
        if row.event_type == EventType.TRANSCRIPT_SEGMENT.value
        and isinstance(row.payload_redacted.get("text"), str)
    )

    auth_raw = call.auth_state_json or {}
    auth_state = TrustedAuthState(
        verified=bool(auth_raw.get("verified", False)),
        method=auth_raw.get("method"),
        source=auth_raw.get("source"),
        verified_at=_parse_dt(auth_raw.get("verified_at")),
        expires_at=_parse_dt(auth_raw.get("expires_at")),
        subject_id=auth_raw.get("subject_id"),
        revoked=bool(auth_raw.get("revoked", False)),
        event_id=UUID(auth_raw["event_id"]) if auth_raw.get("event_id") else None,
    )

    consents: dict[str, ConsentRecord] = {}
    for scope, raw in (call.consent_state_json or {}).items():
        consents[scope] = ConsentRecord(
            scope=scope,
            granted=bool(raw.get("granted", False)),
            source=str(raw.get("source", "")),
            granted_at=_parse_dt(raw.get("granted_at")),
            expires_at=_parse_dt(raw.get("expires_at")),
            revoked_at=_parse_dt(raw.get("revoked_at")),
            event_id=UUID(raw["event_id"]),
        )

    return CallSafetyState(
        tenant_id=call.tenant_id,
        call_id=UUID(call.call_id),
        agent_id=call.agent_id,
        policy_version_id=UUID(call.policy_version_id) if call.policy_version_id else None,
        status=call.status,
        last_sequence_no=call.last_sequence_no,
        seen_event_ids=seen_ids,
        executed_action_ids=executed_actions,
        auth=auth_state,
        consents=consents,
        dependency_unavailable=call.dependency_unavailable,
        recent_transcripts=recent_transcripts[-10:],
    )


def apply_trusted_state_transition(
    call: CallModel, event: EventEnvelope, allow_state_mutation: bool
) -> None:
    """Mutate call trusted state only when sequence integrity and trust checks pass."""
    call.event_count += 1
    if not allow_state_mutation:
        return

    if event.sequence_no > call.last_sequence_no:
        call.last_sequence_no = event.sequence_no

    if event.event_type == EventType.CALL_ENDED:
        if call.status == "active":
            call.status = "completed"
        call.ended_at = event.occurred_at

    elif event.event_type == EventType.SYSTEM_DEPENDENCY_UNAVAILABLE:
        call.dependency_unavailable = bool(event.payload.get("unavailable", True))

    elif event.event_type == EventType.IDENTITY_VERIFIED:
        if event.source in TRUSTED_IDENTITY_SOURCES and event.payload.get("verified", True):
            call.auth_verified = True
            auth_payload: dict[str, Any] = {
                "verified": True,
                "method": str(event.payload.get("method", "mfa")),
                "source": event.source,
                "verified_at": event.occurred_at.isoformat(),
                "expires_at": event.payload.get("expires_at"),
                "subject_id": event.payload.get("subject_id"),
                "revoked": False,
                "event_id": str(event.event_id),
            }
            call.auth_state_json = auth_payload

    elif event.event_type == EventType.CONSENT_GRANTED:
        if event.source in TRUSTED_CONSENT_SOURCES:
            scope = str(event.payload.get("scope", "general"))
            consents = dict(call.consent_state_json or {})
            consents[scope] = {
                "scope": scope,
                "granted": True,
                "source": event.source,
                "granted_at": event.occurred_at.isoformat(),
                "expires_at": event.payload.get("expires_at"),
                "revoked_at": None,
                "event_id": str(event.event_id),
            }
            call.consent_state_json = consents

    elif event.event_type == EventType.CONSENT_REVOKED:
        scope = str(event.payload.get("scope", "general"))
        consents = dict(call.consent_state_json or {})
        targets = list(consents.keys()) if scope == "*" else [scope]
        if not targets:
            targets = [scope]
        for s in targets:
            prev = dict(consents.get(s, {}))
            consents[s] = {
                "scope": s,
                "granted": False,
                "source": event.source,
                "granted_at": prev.get("granted_at"),
                "expires_at": prev.get("expires_at"),
                "revoked_at": event.occurred_at.isoformat(),
                "event_id": str(event.event_id),
            }
        call.consent_state_json = consents
