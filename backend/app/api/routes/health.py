"""Health, authentication, agents, invariants, and demo reset routes."""

from __future__ import annotations

import time
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.adapters.database.models import AgentModel, CallModel
from app.adapters.database.session import get_db
from app.adapters.event_bus.memory_bus import event_bus
from app.api.dependencies import (
    AuthContext,
    create_access_token,
    enforce_rate_limit,
    get_auth_context,
    require_role,
)
from app.config import get_settings
from app.domain.incidents import UserRole
from app.domain.invariants import INVARIANT_CATALOG
from app.observability import telemetry
from app.schemas.api import AuthLoginRequest, HealthDependencyStatus, HealthResponse
from app.services.audit_service import audit_service
from app.services.decision_service import advisory_adapter
from app.services.seed_service import seed_demo_data

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthResponse)
def get_health(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    t0 = time.perf_counter()
    db_status = "healthy"
    db_detail = "Connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_status = "unhealthy"
        db_detail = str(exc)
    db_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    telemetry.record_db_query(db_ms)

    dialect = db.bind.dialect.name if db.bind is not None else "unknown"
    deps = [
        HealthDependencyStatus(
            name="database", status=db_status, detail=db_detail, latency_ms=db_ms
        ),
        HealthDependencyStatus(
            name="event_bus",
            status="healthy",
            detail=f"In-memory bounded bus ({event_bus.subscriber_count} subscribers)",
        ),
        HealthDependencyStatus(
            name="advisory_classifier",
            status="healthy",
            detail=f"{advisory_adapter.adapter_name} (local deterministic mode)",
        ),
        HealthDependencyStatus(
            name="safety_core",
            status="degraded" if settings.simulate_dependency_failure else "healthy",
            detail="Deterministic invariant & policy gateway",
        ),
    ]
    overall = "healthy" if db_status == "healthy" else "degraded"
    return HealthResponse(
        status=overall,
        environment=settings.env,
        demo_mode=settings.demo_mode,
        build_version=settings.build_version,
        engine_version=settings.engine_version,
        database_dialect=dialect,
        dependencies=deps,
        event_bus={
            "active_subscribers": event_bus.subscriber_count,
            "total_published": event_bus.total_published,
            "total_dropped_backpressure": event_bus.total_dropped,
        },
        telemetry=telemetry.snapshot(),
    )


@router.post(
    "/auth/login",
    dependencies=[Depends(enforce_rate_limit("login", 30))],
)
def login_demo(req: AuthLoginRequest) -> dict:
    settings = get_settings()
    if not settings.demo_mode:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "DEMO_LOGIN_DISABLED",
                "message": "Demo login endpoint is disabled when AEGIS_DEMO_MODE=false.",
            },
        )
    role = req.role or UserRole.OPERATOR.value
    token = create_access_token(actor=req.email, tenant_id=req.tenant_id, role=role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "actor": req.email,
        "tenant_id": req.tenant_id,
        "role": role,
        "is_demo_token": True,
    }


@router.get("/agents")
def list_agents(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict:
    agents = db.execute(
        select(AgentModel)
        .where(AgentModel.tenant_id == ctx.tenant_id)
        .order_by(AgentModel.agent_id.asc())
    ).scalars().all()
    calls = db.execute(
        select(CallModel).where(CallModel.tenant_id == ctx.tenant_id)
    ).scalars().all()
    call_counts: dict[str, int] = {}
    active_counts: dict[str, int] = {}
    for c in calls:
        call_counts[c.agent_id] = call_counts.get(c.agent_id, 0) + 1
        if c.status == "active":
            active_counts[c.agent_id] = active_counts.get(c.agent_id, 0) + 1

    return {
        "items": [
            {
                "agent_id": a.agent_id,
                "name": a.name,
                "version": a.version,
                "status": a.status,
                "environment": a.environment,
                "is_demo": a.is_demo,
                "total_calls": call_counts.get(a.agent_id, 0),
                "active_calls": active_counts.get(a.agent_id, 0),
            }
            for a in agents
        ]
    }


@router.get("/invariants")
def list_invariants() -> dict:
    return {"items": [inv.model_dump(mode="json") for inv in INVARIANT_CATALOG]}


@router.post("/demo/reset")
def reset_demo(
    ctx: AuthContext = Depends(require_role(UserRole.PLATFORM_ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    if not settings.demo_mode:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "DEMO_RESET_DISABLED",
                "message": "Demo reset is disabled outside LOCAL_DEMO mode.",
            },
        )
    res = seed_demo_data(db, reset_existing=True)
    audit_service.append_record(
        db,
        tenant_id=ctx.tenant_id,
        actor_identity=ctx.actor,
        action_type="demo.reset",
        reason_code="DEMO_DATA_RESET",
        correlation_id=str(uuid4()),
        details={"reset_by": ctx.actor},
    )
    db.commit()
    return res
