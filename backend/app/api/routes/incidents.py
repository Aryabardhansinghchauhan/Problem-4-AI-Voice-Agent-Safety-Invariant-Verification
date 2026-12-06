"""Incident center routes: filter, reconstruct, acknowledge, resolve, notes, export."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.adapters.database.models import IncidentModel
from app.adapters.database.session import get_db
from app.api.dependencies import AuthContext, get_auth_context, require_role
from app.domain.incidents import UserRole
from app.schemas.api import IncidentAckRequest, IncidentNoteRequest, IncidentResolveRequest
from app.services.incident_service import incident_service

router = APIRouter(tags=["incidents"])


def _inc_dict(inc: IncidentModel) -> dict[str, Any]:
    return {
        "incident_id": inc.incident_id,
        "tenant_id": inc.tenant_id,
        "call_id": inc.call_id,
        "agent_id": inc.agent_id,
        "decision_id": inc.decision_id,
        "policy_version_id": inc.policy_version_id,
        "severity": inc.severity,
        "status": inc.status,
        "category": inc.category,
        "violated_invariants": inc.violated_invariants,
        "title": inc.title,
        "summary": inc.summary,
        "assigned_to": inc.assigned_to,
        "correlation_id": inc.correlation_id,
        "is_demo": inc.is_demo,
        "created_at": inc.created_at.isoformat(),
        "acknowledged_at": inc.acknowledged_at.isoformat() if inc.acknowledged_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
    }


@router.get("/incidents")
def list_incidents(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    category: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    call_id: str | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = select(IncidentModel).where(IncidentModel.tenant_id == ctx.tenant_id)
    count_q = select(func.count()).select_from(IncidentModel).where(
        IncidentModel.tenant_id == ctx.tenant_id
    )

    for col, val in (
        (IncidentModel.severity, severity),
        (IncidentModel.status, status),
        (IncidentModel.category, category),
        (IncidentModel.agent_id, agent_id),
        (IncidentModel.call_id, call_id),
    ):
        if val:
            q = q.where(col == val)
            count_q = count_q.where(col == val)

    if date_from:
        q = q.where(IncidentModel.created_at >= date_from)
        count_q = count_q.where(IncidentModel.created_at >= date_from)
    if date_to:
        q = q.where(IncidentModel.created_at <= date_to)
        count_q = count_q.where(IncidentModel.created_at <= date_to)

    total = int(db.scalar(count_q) or 0)
    rows = db.execute(
        q.order_by(desc(IncidentModel.created_at)).offset(offset).limit(limit)
    ).scalars().all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_inc_dict(r) for r in rows],
    }


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return incident_service.reconstruct_incident(
            db, tenant_id=ctx.tenant_id, incident_id=incident_id
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404,
            detail={"code": "INCIDENT_NOT_FOUND", "message": str(exc)},
        ) from exc


@router.post("/incidents/{incident_id}/acknowledge")
def acknowledge_incident(
    incident_id: str,
    req: IncidentAckRequest,
    ctx: AuthContext = Depends(require_role(UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        inc = incident_service.acknowledge(
            db,
            tenant_id=ctx.tenant_id,
            incident_id=incident_id,
            actor=ctx.actor,
            assigned_to=req.assigned_to,
            note=req.note,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return _inc_dict(inc)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "INCIDENT_NOT_FOUND", "message": str(exc)}
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail={"code": "INVALID_INCIDENT_TRANSITION", "message": str(exc)}
        ) from exc


@router.post("/incidents/{incident_id}/resolve")
def resolve_incident(
    incident_id: str,
    req: IncidentResolveRequest,
    ctx: AuthContext = Depends(require_role(UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        inc = incident_service.resolve(
            db,
            tenant_id=ctx.tenant_id,
            incident_id=incident_id,
            actor=ctx.actor,
            note=req.note,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return _inc_dict(inc)
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "INCIDENT_NOT_FOUND", "message": str(exc)}
        ) from exc


@router.post("/incidents/{incident_id}/notes")
def add_incident_note(
    incident_id: str,
    req: IncidentNoteRequest,
    ctx: AuthContext = Depends(require_role(UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        note = incident_service.add_note(
            db,
            tenant_id=ctx.tenant_id,
            incident_id=incident_id,
            author=ctx.actor,
            note_text=req.note,
            correlation_id=str(uuid4()),
        )
        db.commit()
        return {
            "note_id": note.note_id,
            "incident_id": note.incident_id,
            "author": note.author,
            "note_text": note.note_text,
            "created_at": note.created_at.isoformat(),
        }
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "INCIDENT_NOT_FOUND", "message": str(exc)}
        ) from exc


@router.get("/incidents/{incident_id}/export")
def export_incident(
    incident_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Any:
    try:
        rec = incident_service.reconstruct_incident(
            db, tenant_id=ctx.tenant_id, incident_id=incident_id
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=404, detail={"code": "INCIDENT_NOT_FOUND", "message": str(exc)}
        ) from exc
    if format == "markdown":
        md = incident_service.render_redacted_markdown_report(rec)
        return PlainTextResponse(content=md, media_type="text/markdown")
    return rec
