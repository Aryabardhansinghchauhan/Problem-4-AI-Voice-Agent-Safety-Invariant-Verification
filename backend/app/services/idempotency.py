"""Database-backed idempotency service for events and logical action executions."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.adapters.database.models import IdempotencyKeyModel


class IdempotencyService:
    """Enforces at-most-once logical execution using relational unique constraints."""

    def get_existing(
        self, db: Session, *, tenant_id: str, scope: str, key: str
    ) -> IdempotencyKeyModel | None:
        return db.execute(
            select(IdempotencyKeyModel).where(
                IdempotencyKeyModel.tenant_id == tenant_id,
                IdempotencyKeyModel.scope == scope,
                IdempotencyKeyModel.idempotency_key == key,
            )
        ).scalar_one_or_none()

    def record_key(
        self,
        db: Session,
        *,
        tenant_id: str,
        scope: str,
        key: str,
        decision_id: str | None,
        status: str,
        response_snapshot: dict[str, Any],
    ) -> tuple[bool, IdempotencyKeyModel]:
        """Attempt to reserve an idempotency key atomically.

        Returns (created_new, record). If a concurrent writer already inserted
        the same key, rolls back the savepoint and returns (False, existing).
        """
        existing = self.get_existing(db, tenant_id=tenant_id, scope=scope, key=key)
        if existing is not None:
            return False, existing

        rec = IdempotencyKeyModel(
            id=str(uuid4()),
            tenant_id=tenant_id,
            scope=scope,
            idempotency_key=key,
            decision_id=decision_id,
            status=status,
            response_snapshot=response_snapshot,
        )
        try:
            with db.begin_nested():
                db.add(rec)
                db.flush()
            return True, rec
        except IntegrityError:
            existing = self.get_existing(db, tenant_id=tenant_id, scope=scope, key=key)
            if existing is None:
                raise
            return False, existing


idempotency_service = IdempotencyService()
