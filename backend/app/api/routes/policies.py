"""Policy studio routes: list, draft, validate, test, diff, activate/rollback."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.adapters.database.models import PolicyVersionModel
from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, get_auth_context, require_role
from app.domain.incidents import UserRole
from app.schemas.api import PolicyCreateDraftRequest
from app.services.policy_service import policy_service

router = APIRouter(tags=["policies"])


def _ver_dict(pv: PolicyVersionModel) -> dict[str, Any]:
    return {
        "policy_version_id": pv.policy_version_id,
        "tenant_id": pv.tenant_id,
        "policy_id": pv.policy_id,
        "version": pv.version,
        "status": pv.status,
        "owner": pv.owner,
        "yaml_content": pv.yaml_content,
        "parsed_json": pv.parsed_json,
        "regression_summary": pv.regression_summary,
        "created_at": pv.created_at.isoformat(),
        "activated_at": pv.activated_at.isoformat() if pv.activated_at else None,
    }


@router.get("/policies")
def list_policies(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.execute(
        select(PolicyVersionModel)
        .where(PolicyVersionModel.tenant_id == ctx.tenant_id)
        .order_by(PolicyVersionModel.policy_id.asc(), desc(PolicyVersionModel.version))
    ).scalars().all()
    return {"items": [_ver_dict(r) for r in rows]}


@router.get("/policies/diff")
def diff_policies(
    base_id: str = Query(...),
    target_id: str = Query(...),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return policy_service.diff_versions(
            db, tenant_id=ctx.tenant_id, base_version_id=base_id, target_version_id=target_id
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "POLICY_NOT_FOUND", "message": str(exc)}
        ) from exc


@router.post("/policies")
def create_policy_draft(
    req: PolicyCreateDraftRequest,
    ctx: AuthContext = Depends(require_role(UserRole.POLICY_ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        ver = policy_service.create_draft(
            db,
            tenant_id=ctx.tenant_id,
            yaml_content=req.yaml_content,
            owner=ctx.actor,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return _ver_dict(ver)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_POLICY_SCHEMA", "message": str(exc)}
        ) from exc


@router.post("/policies/{policy_version_id}/validate")
def validate_policy(
    policy_version_id: str,
    ctx: AuthContext = Depends(require_role(UserRole.POLICY_ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        ver = policy_service.validate_version(
            db,
            tenant_id=ctx.tenant_id,
            policy_version_id=policy_version_id,
            actor=ctx.actor,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return _ver_dict(ver)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "POLICY_NOT_FOUND", "message": str(exc)}
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail={"code": "INVALID_POLICY_SCHEMA", "message": str(exc)}
        ) from exc


@router.post("/policies/{policy_version_id}/test")
def test_policy(
    policy_version_id: str,
    ctx: AuthContext = Depends(require_role(UserRole.POLICY_ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        summary = policy_service.run_regression_tests(
            db,
            tenant_id=ctx.tenant_id,
            policy_version_id=policy_version_id,
            actor=ctx.actor,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return summary
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "POLICY_NOT_FOUND", "message": str(exc)}
        ) from exc


@router.post("/policies/{policy_version_id}/activate")
def activate_policy(
    policy_version_id: str,
    ctx: AuthContext = Depends(require_role(UserRole.POLICY_ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        ver = policy_service.activate_version(
            db,
            tenant_id=ctx.tenant_id,
            policy_version_id=policy_version_id,
            actor=ctx.actor,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return _ver_dict(ver)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "POLICY_NOT_FOUND", "message": str(exc)}
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail={"code": "POLICY_ACTIVATION_BLOCKED", "message": str(exc)}
        ) from exc
