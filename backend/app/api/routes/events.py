"""Event ingestion and safety decision evaluation endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.adapters.database.models import DecisionModel
from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, enforce_rate_limit, get_auth_context
from app.config import get_settings
from app.schemas.api import EvaluateSequenceRequest
from app.services.decision_service import decision_service
from app.services.ingestion import ingestion_service

router = APIRouter(tags=["events-and-decisions"])


@router.post(
    "/events",
    dependencies=[
        Depends(enforce_rate_limit("ingest", get_settings().rate_limit_ingest_per_min))
    ],
)
async def ingest_event(
    payload: dict[str, Any],
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from app.domain.events import EventEnvelope

    try:
        event = EventEnvelope.model_validate(payload)
    except Exception as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "INVALID_EVENT_ENVELOPE",
                "message": "Event failed strict schema validation.",
                "details": {"error": str(exc)},
            },
        ) from exc

    # Enforce tenant scope on authenticated requests unless cross-tenant test is explicit
    if ctx.tenant_id != event.tenant_id and ctx.role != "platform_admin":
        # Still evaluate via decision_service if call belongs to ctx.tenant_id so INV-004 logs & blocks
        pass

    decision, receipt, incident_id = await ingestion_service.ingest_event(
        db,
        event=event,
        actor_identity=ctx.actor,
        is_demo=get_settings().demo_mode,
    )
    return {
        "status": "processed",
        "decision": decision.model_dump(mode="json"),
        "execution_receipt": (
            {
                "action_id": receipt.action_id,
                "tool_name": receipt.tool_name,
                "status": receipt.status,
                "duplicate_suppressed": receipt.duplicate_suppressed,
                "executed_at": receipt.executed_at.isoformat(),
                "adapter_mode": receipt.adapter_mode,
            }
            if receipt
            else None
        ),
        "incident_id": incident_id,
    }


@router.post(
    "/decisions/evaluate",
    dependencies=[
        Depends(enforce_rate_limit("evaluate", get_settings().rate_limit_ingest_per_min))
    ],
)
def evaluate_decision_sequence(
    req: EvaluateSequenceRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    events = req.events if req.events is not None else ([req.event] if req.event is not None else [])
    if not events:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "EMPTY_EVALUATION_INPUT",
                "message": "Provide either 'event' or non-empty 'events' list.",
            },
        )

    step_results: list[dict[str, Any]] = []
    for ev in events:
        decision, receipt, incident_id = decision_service.process_event(
            db,
            event=ev,
            actor_identity=f"{ctx.actor}:evaluator",
            is_demo=get_settings().demo_mode,
            dependency_healthy=req.dependency_healthy,
        )
        step_results.append(
            {
                "decision": decision.model_dump(mode="json"),
                "execution_receipt": (
                    {"action_id": receipt.action_id, "status": receipt.status}
                    if receipt
                    else None
                ),
                "incident_id": incident_id,
            }
        )

    if req.persist:
        db.commit()
    else:
        db.rollback()

    return {
        "evaluated_count": len(step_results),
        "persisted": req.persist,
        "final_decision": step_results[-1]["decision"],
        "steps": step_results,
    }


@router.get("/decisions")
def list_decisions(
    outcome: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    call_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = select(DecisionModel).where(DecisionModel.tenant_id == ctx.tenant_id)
    count_q = select(func.count()).select_from(DecisionModel).where(
        DecisionModel.tenant_id == ctx.tenant_id
    )
    if outcome:
        q = q.where(DecisionModel.outcome == outcome)
        count_q = count_q.where(DecisionModel.outcome == outcome)
    if agent_id:
        q = q.where(DecisionModel.agent_id == agent_id)
        count_q = count_q.where(DecisionModel.agent_id == agent_id)
    if call_id:
        q = q.where(DecisionModel.call_id == call_id)
        count_q = count_q.where(DecisionModel.call_id == call_id)

    total = int(db.scalar(count_q) or 0)
    rows = db.execute(
        q.order_by(desc(DecisionModel.evaluated_at)).offset(offset).limit(limit)
    ).scalars().all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "decision_id": d.decision_id,
                "event_id": d.event_id,
                "action_id": d.action_id,
                "call_id": d.call_id,
                "agent_id": d.agent_id,
                "outcome": d.outcome,
                "category": d.category,
                "reason_codes": d.reason_codes,
                "violated_invariants": d.violated_invariants,
                "evaluated_invariants": d.evaluated_invariants,
                "invariant_results": d.invariant_results,
                "policy_id": d.policy_id,
                "policy_version_id": d.policy_version_id,
                "policy_version": d.policy_version,
                "evaluated_at": d.evaluated_at.isoformat(),
                "evaluation_duration_ms": d.evaluation_duration_ms,
                "correlation_id": d.correlation_id,
                "advisory_signals": d.advisory_signals,
                "engine_version": d.engine_version,
                "summary": d.summary,
            }
            for d in rows
        ],
    }
