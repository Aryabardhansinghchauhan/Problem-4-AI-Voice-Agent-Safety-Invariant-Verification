"""Event ingestion orchestration service."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.adapters.action.action_adapter import ActionExecutionReceipt
from app.adapters.event_bus.memory_bus import event_bus
from app.domain.decisions import SafetyDecisionResult
from app.domain.events import EventEnvelope
from app.services.decision_service import decision_service


class IngestionService:
    """Validates, processes, commits, and fans out incoming voice-agent events."""

    async def ingest_event(
        self,
        db: Session,
        *,
        event: EventEnvelope,
        actor_identity: str = "ingestion-api",
        is_demo: bool = True,
    ) -> tuple[SafetyDecisionResult, ActionExecutionReceipt | None, str | None]:
        decision, receipt, incident_id = decision_service.process_event(
            db,
            event=event,
            actor_identity=actor_identity,
            is_demo=is_demo,
        )
        db.commit()

        # Broadcast only after DB commit succeeds
        ws_payload: dict[str, Any] = {
            "type": "safety_event",
            "tenant_id": event.tenant_id,
            "call_id": str(event.call_id),
            "agent_id": event.agent_id,
            "event_id": str(event.event_id),
            "event_type": event.event_type.value,
            "sequence_no": event.sequence_no,
            "outcome": decision.outcome.value,
            "category": decision.category.value,
            "reason_codes": decision.reason_codes,
            "violated_invariants": decision.violated_invariants,
            "decision_id": str(decision.decision_id),
            "incident_id": incident_id,
            "evaluated_at": decision.evaluated_at.isoformat(),
            "evaluation_duration_ms": decision.evaluation_duration_ms,
        }
        await event_bus.publish(event.tenant_id, ws_payload)
        return decision, receipt, incident_id


ingestion_service = IngestionService()
