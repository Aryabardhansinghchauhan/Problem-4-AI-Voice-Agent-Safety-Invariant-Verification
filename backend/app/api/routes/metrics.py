"""Metrics and analytics endpoints backed by persisted database records."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, get_auth_context
from app.services.metrics_service import metrics_service

router = APIRouter(tags=["metrics"])


@router.get("/metrics/summary")
def get_metrics_summary(
    time_range: str = Query(default="24h", pattern="^(1h|24h|7d|30d|all)$"),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict:
    return metrics_service.get_summary(db, tenant_id=ctx.tenant_id, time_range=time_range)


@router.get("/metrics/analytics")
def get_analytics(
    time_range: str = Query(default="24h", pattern="^(1h|24h|7d|30d|all)$"),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict:
    return metrics_service.get_analytics(db, tenant_id=ctx.tenant_id, time_range=time_range)
