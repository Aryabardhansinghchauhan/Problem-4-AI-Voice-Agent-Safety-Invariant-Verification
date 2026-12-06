"""Live calls and per-call event timeline routes."""

from __future__ import annotations

from datetime import UTC
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.adapters.database.models import CallModel, DecisionModel, EventModel
from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, get_auth_context

router = APIRouter(tags=["calls"])


def _call_dict(c: CallModel) -> dict[str, Any]:
    start = c.started_at.replace(tzinfo=UTC) if c.started_at.tzinfo is None else c.started_at
    end = (
        (c.ended_at.replace(tzinfo=UTC) if c.ended_at.tzinfo is None else c.ended_at)
        if c.ended_at
        else None
    )
    duration_sec = round((end - start).total_seconds(), 1) if end else None
    return {
        "call_id": c.call_id,
        "tenant_id": c.tenant_id,
        "agent_id": c.agent_id,
        "status": c.status,
        "risk_state": c.risk_state,
        "policy_version_id": c.policy_version_id,
        "last_sequence_no": c.last_sequence_no,
        "event_count": c.event_count,
        "auth_verified": c.auth_verified,
        "consent_scopes": list((c.consent_state_json or {}).keys()),
        "is_demo": c.is_demo,
        "started_at": start.isoformat(),
        "ended_at": end.isoformat() if end else None,
        "duration_seconds": duration_sec,
    }


@router.get("/calls")
def list_calls(
    search: str | None = Query(default=None),
    status: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = select(CallModel).where(CallModel.tenant_id == ctx.tenant_id)
    count_q = select(func.count()).select_from(CallModel).where(
        CallModel.tenant_id == ctx.tenant_id
    )
    if status:
        q = q.where(CallModel.status == status)
        count_q = count_q.where(CallModel.status == status)
    if agent_id:
        q = q.where(CallModel.agent_id == agent_id)
        count_q = count_q.where(CallModel.agent_id == agent_id)
    if search:
        pattern = f"%{search.strip()}%"
        cond = or_(CallModel.call_id.ilike(pattern), CallModel.agent_id.ilike(pattern))
        q = q.where(cond)
        count_q = count_q.where(cond)

    total = int(db.scalar(count_q) or 0)
    rows = db.execute(
        q.order_by(desc(CallModel.started_at)).offset(offset).limit(limit)
    ).scalars().all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_call_dict(c) for c in rows],
    }


@router.get("/calls/{call_id}")
def get_call_detail(
    call_id: str,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    c = db.execute(
        select(CallModel).where(
            CallModel.tenant_id == ctx.tenant_id, CallModel.call_id == call_id
        )
    ).scalar_one_or_none()
    if c is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "CALL_NOT_FOUND", "message": f"Call {call_id} not found."},
        )
    data = _call_dict(c)
    data["auth_state"] = c.auth_state_json
    data["consent_state"] = c.consent_state_json
    return data


@router.get("/calls/{call_id}/events")
def get_call_events(
    call_id: str,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    call = db.execute(
        select(CallModel).where(
            CallModel.tenant_id == ctx.tenant_id, CallModel.call_id == call_id
        )
    ).scalar_one_or_none()
    if call is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "CALL_NOT_FOUND", "message": f"Call {call_id} not found."},
        )

    events = db.execute(
        select(EventModel)
        .where(EventModel.tenant_id == ctx.tenant_id, EventModel.call_id == call_id)
        .order_by(EventModel.sequence_no.asc(), EventModel.received_at.asc())
    ).scalars().all()
    decisions = db.execute(
        select(DecisionModel).where(
            DecisionModel.tenant_id == ctx.tenant_id, DecisionModel.call_id == call_id
        )
    ).scalars().all()
    dec_by_event = {d.event_id: d for d in decisions}

    timeline = []
    for ev in events:
        dec = dec_by_event.get(ev.event_id)
        timeline.append(
            {
                "event_id": ev.event_id,
                "sequence_no": ev.sequence_no,
                "occurred_at": ev.occurred_at.isoformat(),
                "received_at": ev.received_at.isoformat(),
                "event_type": ev.event_type,
                "source": ev.source,
                "agent_id": ev.agent_id,
                "correlation_id": ev.correlation_id,
                "payload": ev.payload_redacted,
                "redaction_applied": ev.redaction_applied,
                "decision": (
                    {
                        "decision_id": dec.decision_id,
                        "outcome": dec.outcome,
                        "category": dec.category,
                        "reason_codes": dec.reason_codes,
                        "violated_invariants": dec.violated_invariants,
                        "policy_id": dec.policy_id,
                        "policy_version": dec.policy_version,
                        "policy_version_id": dec.policy_version_id,
                        "evaluation_duration_ms": dec.evaluation_duration_ms,
                        "summary": dec.summary,
                    }
                    if dec
                    else None
                ),
            }
        )
    return {"call_id": call_id, "items": timeline}
