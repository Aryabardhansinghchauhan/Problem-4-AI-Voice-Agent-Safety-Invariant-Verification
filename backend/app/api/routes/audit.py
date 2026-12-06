"""Audit trail search, hash-chain verification, and redacted export routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.adapters.database.models import AuditRecordModel
from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, get_auth_context
from app.services.audit_service import audit_service

router = APIRouter(tags=["audit"])


def _audit_dict(r: AuditRecordModel) -> dict[str, Any]:
    return {
        "record_id": r.record_id,
        "chain_index": r.chain_index,
        "timestamp": r.timestamp.isoformat(),
        "tenant_id": r.tenant_id,
        "call_id": r.call_id,
        "agent_id": r.agent_id,
        "actor_identity": r.actor_identity,
        "action_type": r.action_type,
        "policy_version_id": r.policy_version_id,
        "engine_version": r.engine_version,
        "reason_code": r.reason_code,
        "correlation_id": r.correlation_id,
        "details_redacted": r.details_redacted,
        "previous_hash": r.previous_hash,
        "current_hash": r.current_hash,
    }


@router.get("/audit")
def list_audit_records(
    search: str | None = Query(default=None),
    action_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = select(AuditRecordModel).where(AuditRecordModel.tenant_id == ctx.tenant_id)
    count_q = select(func.count()).select_from(AuditRecordModel).where(
        AuditRecordModel.tenant_id == ctx.tenant_id
    )
    if action_type:
        q = q.where(AuditRecordModel.action_type == action_type)
        count_q = count_q.where(AuditRecordModel.action_type == action_type)
    if search:
        pattern = f"%{search.strip()}%"
        cond = or_(
            AuditRecordModel.actor_identity.ilike(pattern),
            AuditRecordModel.reason_code.ilike(pattern),
            AuditRecordModel.action_type.ilike(pattern),
            AuditRecordModel.correlation_id.ilike(pattern),
            AuditRecordModel.call_id.ilike(pattern),
        )
        q = q.where(cond)
        count_q = count_q.where(cond)

    total = int(db.scalar(count_q) or 0)
    rows = db.execute(
        q.order_by(desc(AuditRecordModel.chain_index)).offset(offset).limit(limit)
    ).scalars().all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_audit_dict(r) for r in rows],
    }


@router.post("/audit/verify")
def verify_audit_chain(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return audit_service.verify_chain(db, tenant_id=ctx.tenant_id)


@router.get("/audit/export")
def export_audit_records(
    limit: int = Query(default=500, ge=1, le=2000),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.execute(
        select(AuditRecordModel)
        .where(AuditRecordModel.tenant_id == ctx.tenant_id)
        .order_by(AuditRecordModel.chain_index.asc())
        .limit(limit)
    ).scalars().all()
    verification = audit_service.verify_chain(db, tenant_id=ctx.tenant_id)
    return {
        "tenant_id": ctx.tenant_id,
        "chain_verification": verification,
        "records": [_audit_dict(r) for r in rows],
    }
