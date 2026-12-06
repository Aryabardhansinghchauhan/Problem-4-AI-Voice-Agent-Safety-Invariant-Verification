"""Adversarial simulation routes."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.adapters.database.models import SimulationCaseModel, SimulationRunModel
from app.adapters.database.session import get_db
from app.api.dependencies import (
    AuthContext,
    enforce_rate_limit,
    get_auth_context,
    require_role,
)
from app.config import get_settings
from app.domain.incidents import UserRole
from app.schemas.api import SimulationCreateRequest
from app.services.simulation_service import simulation_service

router = APIRouter(tags=["simulations"])


def _run_dict(r: SimulationRunModel) -> dict[str, Any]:
    return {
        "run_id": r.run_id,
        "tenant_id": r.tenant_id,
        "mode": r.mode,
        "seed": r.seed,
        "concurrency": r.concurrency,
        "events_per_case": r.events_per_case,
        "status": r.status,
        "total_cases": r.total_cases,
        "passed_cases": r.passed_cases,
        "failed_cases": r.failed_cases,
        "cancelled": r.cancelled,
        "started_at": r.started_at.isoformat(),
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
    }


@router.get("/simulations/catalog")
def get_simulation_catalog() -> dict[str, Any]:
    return {"items": simulation_service.list_catalog()}


@router.get("/simulations")
def list_simulation_runs(
    limit: int = Query(default=20, ge=1, le=100),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    runs = db.execute(
        select(SimulationRunModel)
        .where(SimulationRunModel.tenant_id == ctx.tenant_id)
        .order_by(desc(SimulationRunModel.created_at))
        .limit(limit)
    ).scalars().all()
    return {"items": [_run_dict(r) for r in runs]}


@router.post(
    "/simulations",
    dependencies=[
        Depends(enforce_rate_limit("simulation", get_settings().rate_limit_simulation_per_min))
    ],
)
def run_simulation(
    req: SimulationCreateRequest,
    ctx: AuthContext = Depends(require_role(UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        run = simulation_service.run_simulation(
            db,
            tenant_id=ctx.tenant_id,
            scenario_ids=req.scenario_ids,
            seed=req.seed,
            concurrency=req.concurrency,
            events_per_case=req.events_per_case,
            actor=ctx.actor,
            correlation_id=str(uuid4()),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_SCENARIO_SELECTION", "message": str(exc)}
        ) from exc

    cases = db.execute(
        select(SimulationCaseModel).where(SimulationCaseModel.run_id == run.run_id)
    ).scalars().all()
    return {
        "run": _run_dict(run),
        "cases": [
            {
                "case_id": c.case_id,
                "scenario_id": c.scenario_id,
                "threat_category": c.threat_category,
                "severity": c.severity,
                "description": c.description,
                "expected_outcome": c.expected_outcome,
                "actual_outcome": c.actual_outcome,
                "expected_invariants": c.expected_invariants,
                "actual_invariants": c.actual_invariants,
                "passed": c.passed,
                "seed": c.seed,
                "call_id": c.call_id,
                "duration_ms": c.duration_ms,
                "trace_json": c.trace_json,
            }
            for c in cases
        ],
    }


@router.get("/simulations/{run_id}")
def get_simulation_run(
    run_id: str,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    run = db.execute(
        select(SimulationRunModel).where(
            SimulationRunModel.tenant_id == ctx.tenant_id,
            SimulationRunModel.run_id == run_id,
        )
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(
            status_code=404, detail={"code": "SIMULATION_NOT_FOUND", "message": f"Run {run_id} not found."}
        )
    cases = db.execute(
        select(SimulationCaseModel).where(SimulationCaseModel.run_id == run.run_id)
    ).scalars().all()
    return {
        "run": _run_dict(run),
        "cases": [
            {
                "case_id": c.case_id,
                "scenario_id": c.scenario_id,
                "threat_category": c.threat_category,
                "severity": c.severity,
                "description": c.description,
                "expected_outcome": c.expected_outcome,
                "actual_outcome": c.actual_outcome,
                "expected_invariants": c.expected_invariants,
                "actual_invariants": c.actual_invariants,
                "passed": c.passed,
                "seed": c.seed,
                "call_id": c.call_id,
                "duration_ms": c.duration_ms,
                "trace_json": c.trace_json,
            }
            for c in cases
        ],
    }


@router.post("/simulations/{run_id}/cancel")
def cancel_simulation_run(
    run_id: str,
    ctx: AuthContext = Depends(require_role(UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        run = simulation_service.cancel_run(db, tenant_id=ctx.tenant_id, run_id=run_id)
        return _run_dict(run)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "SIMULATION_NOT_FOUND", "message": str(exc)}
        ) from exc
