"""Incident generation, workflow transitions, causal reconstruction, and redacted export."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.database.models import (
    DecisionModel,
    EventModel,
    IncidentModel,
    IncidentNoteModel,
    PolicyVersionModel,
)
from app.domain.decisions import DecisionOutcome, SafetyDecisionResult
from app.domain.incidents import IncidentSeverity, IncidentStatus
from app.domain.redaction import redact_mapping, redact_text
from app.services.audit_service import audit_service


def _derive_severity(decision: SafetyDecisionResult) -> str:
    if any(inv in ("INV-004", "INV-010", "INV-006", "INV-001", "INV-008") for inv in decision.violated_invariants):
        return IncidentSeverity.CRITICAL.value
    if decision.outcome == DecisionOutcome.BLOCK:
        return IncidentSeverity.HIGH.value
    if decision.outcome == DecisionOutcome.ESCALATE:
        return IncidentSeverity.MEDIUM.value
    return IncidentSeverity.LOW.value


class IncidentService:
    """Manages safety incidents, causal timelines, notes, and redacted reports."""

    def create_from_decision(
        self,
        db: Session,
        *,
        decision: SafetyDecisionResult,
        is_demo: bool = True,
    ) -> IncidentModel | None:
        if decision.outcome == DecisionOutcome.ALLOW:
            return None

        severity = _derive_severity(decision)
        category = (
            decision.violated_invariants[0]
            if decision.violated_invariants
            else decision.category.value
        )
        title = (
            f"{decision.outcome.value}: {', '.join(decision.reason_codes[:2])}"
            [:195]
        )
        inc = IncidentModel(
            incident_id=str(uuid4()),
            tenant_id=decision.tenant_id,
            call_id=str(decision.call_id),
            agent_id=decision.agent_id,
            decision_id=str(decision.decision_id),
            policy_version_id=str(decision.policy_version_id) if decision.policy_version_id else None,
            severity=severity,
            status=IncidentStatus.OPEN.value,
            category=category,
            violated_invariants=decision.violated_invariants,
            title=title,
            summary=decision.summary,
            correlation_id=str(decision.correlation_id),
            is_demo=is_demo,
        )
        db.add(inc)
        db.flush()
        return inc

    def acknowledge(
        self,
        db: Session,
        *,
        tenant_id: str,
        incident_id: str,
        actor: str,
        assigned_to: str | None = None,
        note: str | None = None,
        correlation_id: str | None = None,
    ) -> IncidentModel:
        inc = self._require(db, tenant_id, incident_id)
        if inc.status == IncidentStatus.RESOLVED.value:
            raise ValueError("Cannot acknowledge an already resolved incident")
        inc.status = IncidentStatus.ACKNOWLEDGED.value
        inc.acknowledged_at = datetime.now(UTC)
        if assigned_to is not None:
            inc.assigned_to = assigned_to
        if note:
            self.add_note(
                db,
                tenant_id=tenant_id,
                incident_id=incident_id,
                author=actor,
                note_text=note,
                correlation_id=correlation_id or inc.correlation_id,
                write_audit=False,
            )
        audit_service.append_record(
            db,
            tenant_id=tenant_id,
            call_id=inc.call_id,
            agent_id=inc.agent_id,
            actor_identity=actor,
            action_type="incident.acknowledged",
            policy_version_id=inc.policy_version_id,
            reason_code="INCIDENT_ACKNOWLEDGED",
            correlation_id=correlation_id or inc.correlation_id,
            details={"incident_id": inc.incident_id, "assigned_to": inc.assigned_to},
        )
        db.flush()
        return inc

    def resolve(
        self,
        db: Session,
        *,
        tenant_id: str,
        incident_id: str,
        actor: str,
        note: str | None = None,
        correlation_id: str | None = None,
    ) -> IncidentModel:
        inc = self._require(db, tenant_id, incident_id)
        inc.status = IncidentStatus.RESOLVED.value
        if inc.acknowledged_at is None:
            inc.acknowledged_at = datetime.now(UTC)
        inc.resolved_at = datetime.now(UTC)
        if note:
            self.add_note(
                db,
                tenant_id=tenant_id,
                incident_id=incident_id,
                author=actor,
                note_text=note,
                correlation_id=correlation_id or inc.correlation_id,
                write_audit=False,
            )
        audit_service.append_record(
            db,
            tenant_id=tenant_id,
            call_id=inc.call_id,
            agent_id=inc.agent_id,
            actor_identity=actor,
            action_type="incident.resolved",
            policy_version_id=inc.policy_version_id,
            reason_code="INCIDENT_RESOLVED",
            correlation_id=correlation_id or inc.correlation_id,
            details={"incident_id": inc.incident_id},
        )
        db.flush()
        return inc

    def add_note(
        self,
        db: Session,
        *,
        tenant_id: str,
        incident_id: str,
        author: str,
        note_text: str,
        correlation_id: str | None = None,
        write_audit: bool = True,
    ) -> IncidentNoteModel:
        inc = self._require(db, tenant_id, incident_id)
        clean_note, _ = redact_text(note_text.strip())
        note_row = IncidentNoteModel(
            note_id=str(uuid4()),
            incident_id=inc.incident_id,
            tenant_id=tenant_id,
            author=author,
            note_text=clean_note,
        )
        db.add(note_row)
        if write_audit:
            audit_service.append_record(
                db,
                tenant_id=tenant_id,
                call_id=inc.call_id,
                agent_id=inc.agent_id,
                actor_identity=author,
                action_type="incident.note_added",
                policy_version_id=inc.policy_version_id,
                reason_code="INCIDENT_NOTE_ADDED",
                correlation_id=correlation_id or inc.correlation_id,
                details={"incident_id": inc.incident_id},
            )
        db.flush()
        return note_row

    def reconstruct_incident(
        self, db: Session, *, tenant_id: str, incident_id: str
    ) -> dict[str, Any]:
        """Reconstruct causal timeline for an incident, marking missing events and uncertain links."""
        inc = self._require(db, tenant_id, incident_id)
        decision = db.execute(
            select(DecisionModel).where(
                DecisionModel.tenant_id == tenant_id,
                DecisionModel.decision_id == inc.decision_id,
            )
        ).scalar_one_or_none()

        policy_ver = None
        if inc.policy_version_id:
            policy_ver = db.execute(
                select(PolicyVersionModel).where(
                    PolicyVersionModel.policy_version_id == inc.policy_version_id
                )
            ).scalar_one_or_none()

        events = db.execute(
            select(EventModel)
            .where(EventModel.tenant_id == tenant_id, EventModel.call_id == inc.call_id)
            .order_by(EventModel.sequence_no.asc(), EventModel.received_at.asc())
        ).scalars().all()

        decisions = db.execute(
            select(DecisionModel).where(
                DecisionModel.tenant_id == tenant_id, DecisionModel.call_id == inc.call_id
            )
        ).scalars().all()
        decision_by_event = {d.event_id: d for d in decisions}
        seen_event_ids = {e.event_id for e in events}

        timeline: list[dict[str, Any]] = []
        missing_sequences: list[int] = []
        uncertain_links: list[str] = []
        expected_seq = 1

        for ev in events:
            if ev.sequence_no > expected_seq:
                for missing_s in range(expected_seq, ev.sequence_no):
                    missing_sequences.append(missing_s)
                    timeline.append(
                        {
                            "kind": "missing_event_gap",
                            "sequence_no": missing_s,
                            "uncertain": True,
                            "message": f"Missing event at sequence_no={missing_s} (causal gap detected).",
                        }
                    )
            expected_seq = max(expected_seq, ev.sequence_no + 1)

            causal_status = "verified"
            if ev.causation_id and ev.causation_id not in seen_event_ids:
                causal_status = "uncertain_missing_parent"
                uncertain_links.append(
                    f"Event {ev.event_id} references missing causation_id {ev.causation_id}"
                )

            ev_dec = decision_by_event.get(ev.event_id)
            redacted_payload, _ = redact_mapping(ev.payload_redacted)
            timeline.append(
                {
                    "kind": "event",
                    "event_id": ev.event_id,
                    "sequence_no": ev.sequence_no,
                    "occurred_at": ev.occurred_at.isoformat(),
                    "event_type": ev.event_type,
                    "source": ev.source,
                    "correlation_id": ev.correlation_id,
                    "causation_id": ev.causation_id,
                    "causal_status": causal_status,
                    "payload": redacted_payload,
                    "decision_id": ev_dec.decision_id if ev_dec else None,
                    "decision_outcome": ev_dec.outcome if ev_dec else None,
                    "reason_codes": ev_dec.reason_codes if ev_dec else [],
                    "is_incident_trigger": ev_dec is not None and ev_dec.decision_id == inc.decision_id,
                }
            )

        notes = db.execute(
            select(IncidentNoteModel)
            .where(
                IncidentNoteModel.tenant_id == tenant_id,
                IncidentNoteModel.incident_id == inc.incident_id,
            )
            .order_by(IncidentNoteModel.created_at.asc())
        ).scalars().all()

        return {
            "incident": {
                "incident_id": inc.incident_id,
                "tenant_id": inc.tenant_id,
                "call_id": inc.call_id,
                "agent_id": inc.agent_id,
                "decision_id": inc.decision_id,
                "policy_version_id": inc.policy_version_id,
                "policy_id": policy_ver.policy_id if policy_ver else "unavailable",
                "policy_version": policy_ver.version if policy_ver else 0,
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
            },
            "trigger_decision": {
                "decision_id": decision.decision_id,
                "outcome": decision.outcome,
                "category": decision.category,
                "reason_codes": decision.reason_codes,
                "violated_invariants": decision.violated_invariants,
                "invariant_results": decision.invariant_results,
                "policy_id": decision.policy_id,
                "policy_version": decision.policy_version,
                "evaluated_at": decision.evaluated_at.isoformat(),
                "evaluation_duration_ms": decision.evaluation_duration_ms,
                "engine_version": decision.engine_version,
            }
            if decision
            else None,
            "timeline": timeline,
            "missing_sequences": missing_sequences,
            "uncertain_links": uncertain_links,
            "notes": [
                {
                    "note_id": n.note_id,
                    "author": n.author,
                    "note_text": n.note_text,
                    "created_at": n.created_at.isoformat(),
                }
                for n in notes
            ],
        }

    def render_redacted_markdown_report(self, reconstruction: dict[str, Any]) -> str:
        inc = reconstruction["incident"]
        dec = reconstruction.get("trigger_decision") or {}
        lines = [
            f"# AEGIS AI Incident Report — {inc['incident_id']}",
            "",
            f"- **Environment Data Label**: {'SIMULATED / DEMO DATA' if inc['is_demo'] else 'RUNTIME'}",
            f"- **Severity**: {inc['severity'].upper()}",
            f"- **Status**: {inc['status']}",
            f"- **Call ID**: `{inc['call_id']}`",
            f"- **Agent ID**: `{inc['agent_id']}`",
            f"- **Policy Version**: `{inc['policy_id']}` v{inc['policy_version']} (`{inc['policy_version_id']}`)",
            f"- **Violated Invariants**: {', '.join(inc['violated_invariants']) or 'None'}",
            f"- **Correlation ID**: `{inc['correlation_id']}`",
            "",
            "## Summary",
            inc["summary"],
            "",
            "## Triggering Decision",
            f"- Outcome: **{dec.get('outcome', 'N/A')}** ({dec.get('category', 'N/A')})",
            f"- Reason Codes: {', '.join(dec.get('reason_codes', []))}",
            f"- Engine Version: `{dec.get('engine_version', 'N/A')}`",
            "",
            "## Causal Timeline (Redacted)",
        ]
        for item in reconstruction["timeline"]:
            if item["kind"] == "missing_event_gap":
                lines.append(f"- [GAP seq={item['sequence_no']}] {item['message']}")
            else:
                dec_tag = f" -> {item['decision_outcome']}" if item.get("decision_outcome") else ""
                lines.append(
                    f"- [seq={item['sequence_no']}] `{item['occurred_at']}` "
                    f"**{item['event_type']}** (src={item['source']}, causal={item['causal_status']}){dec_tag}"
                )
        if reconstruction["missing_sequences"]:
            lines.extend(["", f"Missing sequence numbers detected: {reconstruction['missing_sequences']}"])
        if reconstruction["uncertain_links"]:
            lines.extend(["", "Uncertain causal links:", *[f"- {u}" for u in reconstruction["uncertain_links"]]])
        if reconstruction["notes"]:
            lines.extend(["", "## Operator Notes"])
            for note in reconstruction["notes"]:
                lines.append(f"- [{note['created_at']}] **{note['author']}**: {note['note_text']}")
        return "\n".join(lines)

    def _require(self, db: Session, tenant_id: str, incident_id: str) -> IncidentModel:
        inc = db.execute(
            select(IncidentModel).where(
                IncidentModel.tenant_id == tenant_id,
                IncidentModel.incident_id == incident_id,
            )
        ).scalar_one_or_none()
        if inc is None:
            raise LookupError(f"Incident {incident_id} not found for tenant {tenant_id}")
        return inc


incident_service = IncidentService()
