"""Append-only hash-chained audit trail service."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.adapters.database.models import AuditRecordModel
from app.config import get_settings
from app.domain.redaction import redact_mapping

GENESIS_HASH = "0" * 64


def sign_chain_head(
    *, tenant_id: str, chain_index: int, latest_hash: str, timestamp_iso: str
) -> str:
    """Sign the audit chain head with an external anchor secret (HMAC-SHA256).

    Production boundary: store this key in KMS/HSM and ship the signed anchor
    to an external WORM bucket or transparency log outside the primary DB.
    """
    secret = get_settings().audit_anchor_secret.encode("utf-8")
    payload = f"{tenant_id}:{chain_index}:{latest_hash}:{timestamp_iso}".encode()
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def compute_record_hash(
    *,
    record_id: str,
    chain_index: int,
    timestamp_iso: str,
    tenant_id: str,
    actor_identity: str,
    action_type: str,
    policy_version_id: str | None,
    engine_version: str,
    reason_code: str,
    correlation_id: str,
    details_redacted: dict[str, Any],
    previous_hash: str,
) -> str:
    """Compute canonical SHA-256 hash over audit record fields and previous_hash."""
    canonical = json.dumps(
        {
            "record_id": record_id,
            "chain_index": chain_index,
            "timestamp": timestamp_iso,
            "tenant_id": tenant_id,
            "actor_identity": actor_identity,
            "action_type": action_type,
            "policy_version_id": policy_version_id,
            "engine_version": engine_version,
            "reason_code": reason_code,
            "correlation_id": correlation_id,
            "details_redacted": details_redacted,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditService:
    """Writes and verifies hash-chained audit records inside caller transactions."""

    def append_record(
        self,
        db: Session,
        *,
        tenant_id: str,
        actor_identity: str,
        action_type: str,
        reason_code: str,
        correlation_id: str,
        call_id: str | None = None,
        agent_id: str | None = None,
        policy_version_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditRecordModel:
        """Append a new redacted, hash-chained audit record without committing."""
        last_rec = db.execute(
            select(AuditRecordModel)
            .where(AuditRecordModel.tenant_id == tenant_id)
            .order_by(AuditRecordModel.chain_index.desc())
            .limit(1)
        ).scalar_one_or_none()

        next_index = 1 if last_rec is None else last_rec.chain_index + 1
        prev_hash = GENESIS_HASH if last_rec is None else last_rec.current_hash
        record_id = str(uuid4())
        now = datetime.now(UTC).replace(microsecond=0)
        now_iso = now.isoformat()
        redacted_details, _ = redact_mapping(details or {})
        engine_version = get_settings().engine_version

        current_hash = compute_record_hash(
            record_id=record_id,
            chain_index=next_index,
            timestamp_iso=now_iso,
            tenant_id=tenant_id,
            actor_identity=actor_identity,
            action_type=action_type,
            policy_version_id=policy_version_id,
            engine_version=engine_version,
            reason_code=reason_code,
            correlation_id=correlation_id,
            details_redacted=redacted_details,
            previous_hash=prev_hash,
        )

        rec = AuditRecordModel(
            record_id=record_id,
            chain_index=next_index,
            timestamp=now,
            tenant_id=tenant_id,
            call_id=call_id,
            agent_id=agent_id,
            actor_identity=actor_identity,
            action_type=action_type,
            policy_version_id=policy_version_id,
            engine_version=engine_version,
            reason_code=reason_code,
            correlation_id=correlation_id,
            details_redacted=redacted_details,
            previous_hash=prev_hash,
            current_hash=current_hash,
        )
        db.add(rec)
        db.flush()
        return rec

    def verify_chain(self, db: Session, *, tenant_id: str) -> dict[str, Any]:
        """Verify SHA-256 hash-chain integrity across all audit records for a tenant."""
        rows = db.execute(
            select(AuditRecordModel)
            .where(AuditRecordModel.tenant_id == tenant_id)
            .order_by(AuditRecordModel.chain_index.asc())
        ).scalars().all()

        if not rows:
            return {
                "valid": True,
                "checked_count": 0,
                "broken_record_id": None,
                "reason": "No audit records exist yet for tenant.",
                "first_hash": None,
                "latest_hash": None,
            }

        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(rows, start=1):
            if rec.chain_index != idx:
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "broken_record_id": rec.record_id,
                    "reason": f"Missing or non-contiguous chain_index: expected {idx}, found {rec.chain_index}.",
                    "first_hash": rows[0].current_hash,
                    "latest_hash": rows[-1].current_hash,
                }
            if rec.previous_hash != expected_prev:
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "broken_record_id": rec.record_id,
                    "reason": "previous_hash does not match prior record's current_hash.",
                    "first_hash": rows[0].current_hash,
                    "latest_hash": rows[-1].current_hash,
                }
            ts = rec.timestamp
            ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
            recomputed = compute_record_hash(
                record_id=rec.record_id,
                chain_index=rec.chain_index,
                timestamp_iso=ts.replace(microsecond=0).isoformat(),
                tenant_id=rec.tenant_id,
                actor_identity=rec.actor_identity,
                action_type=rec.action_type,
                policy_version_id=rec.policy_version_id,
                engine_version=rec.engine_version,
                reason_code=rec.reason_code,
                correlation_id=rec.correlation_id,
                details_redacted=rec.details_redacted,
                previous_hash=rec.previous_hash,
            )
            if recomputed != rec.current_hash:
                return {
                    "valid": False,
                    "checked_count": idx - 1,
                    "broken_record_id": rec.record_id,
                    "reason": "Record payload hash mismatch (tampering or corruption detected).",
                    "first_hash": rows[0].current_hash,
                    "latest_hash": rows[-1].current_hash,
                }
            expected_prev = rec.current_hash

        total = db.scalar(
            select(func.count()).select_from(AuditRecordModel).where(AuditRecordModel.tenant_id == tenant_id)
        ) or len(rows)
        head = rows[-1]
        anchored_at = datetime.now(UTC).replace(microsecond=0).isoformat()
        anchor_sig = sign_chain_head(
            tenant_id=tenant_id,
            chain_index=head.chain_index,
            latest_hash=head.current_hash,
            timestamp_iso=anchored_at,
        )
        return {
            "valid": True,
            "checked_count": int(total),
            "broken_record_id": None,
            "reason": f"All {total} audit records verified cleanly against SHA-256 hash chain.",
            "first_hash": rows[0].current_hash,
            "latest_hash": head.current_hash,
            "external_anchor": {
                "chain_index": head.chain_index,
                "latest_hash": head.current_hash,
                "anchored_at": anchored_at,
                "hmac_sha256_signature": anchor_sig,
                "limitation_note": (
                    "A DB-internal hash chain detects partial tampering, but a privileged DB "
                    "superuser could rewrite and re-hash the entire table. Periodically anchor "
                    "this signed chain head outside the primary database (e.g., KMS + WORM storage)."
                ),
            },
        }


audit_service = AuditService()
