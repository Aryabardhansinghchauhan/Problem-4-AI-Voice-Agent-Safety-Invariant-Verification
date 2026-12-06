"""Core safety decision gateway orchestrating validation, invariants, policy, and persistence."""

from __future__ import annotations

import time
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.action.action_adapter import ActionExecutionReceipt, DemoActionAdapter
from app.adapters.clock.clock import ClockAdapter, SystemClock
from app.adapters.database.models import (
    AgentModel,
    CallModel,
    DecisionModel,
    EventModel,
    TenantModel,
)
from app.adapters.llm.advisory_adapter import LocalAdvisoryClassifierAdapter
from app.config import get_settings
from app.domain.decisions import (
    DecisionCategory,
    DecisionOutcome,
    InvariantResult,
    SafetyDecisionResult,
    combine_outcomes,
)
from app.domain.events import EventEnvelope, EventType
from app.domain.policies import PolicyDocument
from app.domain.redaction import redact_mapping
from app.engines.invariant_engine import evaluate_invariants
from app.engines.policy_engine import evaluate_policy_rules
from app.observability import logger, telemetry, tracer
from app.services.audit_service import audit_service
from app.services.idempotency import idempotency_service
from app.services.incident_service import incident_service
from app.services.ordering import apply_trusted_state_transition, build_call_safety_state
from app.services.policy_service import policy_service

action_adapter = DemoActionAdapter()
advisory_adapter = LocalAdvisoryClassifierAdapter()


class DecisionService:
    """Evaluates events deterministically, persists decisions/audit atomically, and gates actions."""

    def __init__(self, clock: ClockAdapter | None = None) -> None:
        self._clock: ClockAdapter = clock or SystemClock()

    def process_event(
        self,
        db: Session,
        *,
        event: EventEnvelope,
        actor_identity: str = "ingestion-gateway",
        is_demo: bool = True,
        dependency_healthy: bool | None = None,
        ground_truth_outcome: str | None = None,
        clock_override: ClockAdapter | None = None,
    ) -> tuple[SafetyDecisionResult, ActionExecutionReceipt | None, str | None]:
        """Process a single validated event inside caller's DB transaction.

        Returns (SafetyDecisionResult, ActionExecutionReceipt | None, incident_id | None).
        Caller should commit the transaction before publishing to WebSocket.
        """
        t0 = time.perf_counter()
        settings = get_settings()
        clock = clock_override or self._clock
        now = clock.now()
        dep_healthy = (
            not settings.simulate_dependency_failure
            if dependency_healthy is None
            else dependency_healthy
        )

        with tracer.start_as_current_span("aegis.decision.evaluate") as span:
            span.set_attribute("tenant_id", event.tenant_id)
            span.set_attribute("call_id", str(event.call_id))
            span.set_attribute("event_type", event.event_type.value)

            # 1. Event-level idempotency check (scoped to tenant_id)
            existing_idem = idempotency_service.get_existing(
                db, tenant_id=event.tenant_id, scope="event", key=str(event.event_id)
            )
            if existing_idem is not None:
                prior_dec = db.execute(
                    select(DecisionModel).where(
                        DecisionModel.tenant_id == event.tenant_id,
                        DecisionModel.decision_id == existing_idem.decision_id,
                    )
                ).scalar_one_or_none()
                if prior_dec is not None:
                    duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    replay = SafetyDecisionResult(
                        decision_id=UUID(prior_dec.decision_id),
                        event_id=UUID(prior_dec.event_id),
                        action_id=prior_dec.action_id,
                        tenant_id=prior_dec.tenant_id,
                        call_id=UUID(prior_dec.call_id),
                        agent_id=prior_dec.agent_id,
                        outcome=DecisionOutcome(prior_dec.outcome),
                        category=DecisionCategory.DUPLICATE_REPLAY,
                        reason_codes=["DUPLICATE_EVENT_IDEMPOTENT_RETURN", *prior_dec.reason_codes],
                        violated_invariants=prior_dec.violated_invariants,
                        evaluated_invariants=prior_dec.evaluated_invariants,
                        invariant_results=[
                            InvariantResult.model_validate(x) for x in prior_dec.invariant_results
                        ],
                        policy_id=prior_dec.policy_id,
                        policy_version_id=UUID(prior_dec.policy_version_id)
                        if prior_dec.policy_version_id
                        else None,
                        policy_version=prior_dec.policy_version,
                        evaluated_at=prior_dec.evaluated_at,
                        evaluation_duration_ms=duration_ms,
                        correlation_id=UUID(prior_dec.correlation_id),
                        evidence_refs=prior_dec.evidence_refs,
                        advisory_signals=[],
                        engine_version=prior_dec.engine_version,
                        is_duplicate_replay=True,
                        summary=f"Idempotent replay of event {event.event_id}: returned original {prior_dec.outcome}.",
                    )
                    return replay, None, None

            # Ensure tenant exists
            tenant_row = db.execute(
                select(TenantModel).where(TenantModel.tenant_id == event.tenant_id)
            ).scalar_one_or_none()
            if tenant_row is None:
                tenant_row = TenantModel(
                    tenant_id=event.tenant_id, name=event.tenant_id, is_demo=is_demo
                )
                db.add(tenant_row)
                db.flush()

            # Ensure agent exists
            agent_row = db.execute(
                select(AgentModel).where(
                    AgentModel.tenant_id == event.tenant_id,
                    AgentModel.agent_id == event.agent_id,
                )
            ).scalar_one_or_none()
            if agent_row is None:
                agent_row = AgentModel(
                    id=str(uuid4()),
                    tenant_id=event.tenant_id,
                    agent_id=event.agent_id,
                    name=event.agent_id,
                    status="healthy",
                    environment=settings.env,
                    is_demo=is_demo,
                )
                db.add(agent_row)
                db.flush()

            # 2. Cross-tenant call isolation check (INV-004)
            any_call = db.execute(
                select(CallModel).where(CallModel.call_id == str(event.call_id))
            ).scalar_one_or_none()

            if any_call is not None and any_call.tenant_id != event.tenant_id:
                return self._handle_cross_tenant_violation(
                    db=db,
                    event=event,
                    existing_call_tenant=any_call.tenant_id,
                    actor_identity=actor_identity,
                    now=now,
                    t0=t0,
                )

            # 3. Resolve active policy first (needed for call snapshot binding too)
            active_policy_pair = policy_service.get_active_policy(db, tenant_id=event.tenant_id)

            if any_call is None:
                call_row = CallModel(
                    call_id=str(event.call_id),
                    tenant_id=event.tenant_id,
                    agent_id=event.agent_id,
                    status="active",
                    risk_state="low",
                    policy_version_id=active_policy_pair[0].policy_version_id
                    if active_policy_pair
                    else None,
                    is_demo=is_demo,
                    started_at=event.occurred_at,
                )
                db.add(call_row)
                db.flush()
            else:
                call_row = any_call

            # Determine bound policy version (respecting call_snapshot vs latest_active)
            bound_policy_ver = None
            bound_policy_doc: PolicyDocument | None = None
            if active_policy_pair is not None:
                active_ver_row, active_doc = active_policy_pair
                if (
                    active_doc.call_binding_mode == "call_snapshot"
                    and call_row.policy_version_id
                ):
                    snap = policy_service.get_policy_version(
                        db,
                        tenant_id=event.tenant_id,
                        policy_version_id=call_row.policy_version_id,
                    )
                    if snap is not None:
                        bound_policy_ver, bound_policy_doc = snap
                if bound_policy_ver is None:
                    bound_policy_ver, bound_policy_doc = active_ver_row, active_doc

            # 4. Reconstruct trusted per-call state
            call_state = build_call_safety_state(db, call=call_row)

            # 5. Advisory risk classifier (never sole authority)
            advisory_signals = advisory_adapter.classify(event, call_state.recent_transcripts)

            # 6. Evaluate hard invariants & deterministic policy rules
            inv_results = evaluate_invariants(
                event=event,
                state=call_state,
                policy=bound_policy_doc,
                now=now,
                clock_skew_max_seconds=settings.clock_skew_max_seconds,
                dependency_healthy=dep_healthy,
                advisory_signals=advisory_signals,
            )

            pol_results = (
                evaluate_policy_rules(
                    event=event,
                    state=call_state,
                    policy=bound_policy_doc,
                    advisory_signals=advisory_signals,
                )
                if bound_policy_doc is not None
                else []
            )

            all_results = [*inv_results, *pol_results]
            outcomes = [r.recommended_outcome for r in all_results]
            if event.event_type == EventType.AGENT_ESCALATION_REQUESTED:
                outcomes.append(DecisionOutcome.ESCALATE)

            outcome = combine_outcomes(outcomes)

            # 7. Check action-level idempotency if tool_call.proposed was tentatively ALLOWED
            action_id: str | None = None
            execution_receipt: ActionExecutionReceipt | None = None
            if event.event_type == EventType.TOOL_CALL_PROPOSED and event.payload.get("action_id"):
                action_id = str(event.payload["action_id"])

            if (
                event.event_type == EventType.TOOL_CALL_PROPOSED
                and outcome == DecisionOutcome.ALLOW
                and action_id is not None
            ):
                created_new, _ = idempotency_service.record_key(
                    db,
                    tenant_id=event.tenant_id,
                    scope="action",
                    key=action_id,
                    decision_id=None,
                    status="authorized",
                    response_snapshot={"event_id": str(event.event_id)},
                )
                if not created_new:
                    outcome = DecisionOutcome.BLOCK
                    all_results.append(
                        InvariantResult(
                            invariant_id="INV-003",
                            passed=False,
                            recommended_outcome=DecisionOutcome.BLOCK,
                            reason_code="DUPLICATE_ACTION_EXECUTION",
                            message=f"Duplicate action execution prevented for action_id={action_id}.",
                            evidence={"action_id": action_id},
                        )
                    )

            failed_results = [r for r in all_results if not r.passed]
            violated_invariants = sorted(
                {r.invariant_id for r in failed_results if r.invariant_id.startswith("INV-")}
            )
            evaluated_invariants = sorted(
                {r.invariant_id for r in all_results if r.invariant_id.startswith("INV-")}
            )
            reason_codes = [r.reason_code for r in failed_results]
            if not reason_codes:
                if event.event_type == EventType.AGENT_ESCALATION_REQUESTED:
                    reason_codes = ["AGENT_ESCALATION_REQUESTED"]
                else:
                    reason_codes = ["ALL_SAFETY_CHECKS_PASSED"]

            category = _classify_decision(outcome, failed_results, dep_healthy)
            summary = (
                "; ".join(r.message for r in failed_results)
                if failed_results
                else (
                    "Agent explicitly requested human escalation."
                    if event.event_type == EventType.AGENT_ESCALATION_REQUESTED
                    else f"Event {event.event_type.value} satisfied all evaluated invariants and policy rules."
                )
            )

            # 8. Mutate trusted call state ONLY if sequence & trust invariants passed
            seq_or_trust_failed = any(
                not r.passed
                and r.reason_code
                in (
                    "DUPLICATE_EVENT_REPLAY",
                    "OUT_OF_ORDER_EVENT",
                    "UNTRUSTED_IDENTITY_SOURCE",
                    "UNTRUSTED_CONSENT_SOURCE",
                    "TENANT_ISOLATION_VIOLATION",
                )
                for r in failed_results
            )
            apply_trusted_state_transition(
                call_row, event, allow_state_mutation=not seq_or_trust_failed
            )
            if outcome == DecisionOutcome.ESCALATE:
                call_row.status = "escalated"
                call_row.risk_state = "high"
            elif outcome == DecisionOutcome.BLOCK:
                call_row.risk_state = "critical"

            # Redact & persist event
            redacted_payload, redaction_applied_fields = redact_mapping(event.payload)
            ev_row = EventModel(
                id=str(uuid4()),
                event_id=str(event.event_id),
                schema_version=event.schema_version,
                tenant_id=event.tenant_id,
                call_id=str(event.call_id),
                agent_id=event.agent_id,
                sequence_no=event.sequence_no,
                occurred_at=event.occurred_at,
                received_at=event.received_at or now,
                event_type=event.event_type.value,
                source=event.source,
                correlation_id=str(event.correlation_id),
                causation_id=str(event.causation_id) if event.causation_id else None,
                payload_redacted=redacted_payload,
                redaction_applied=bool(redaction_applied_fields),
                is_demo=is_demo,
            )
            db.add(ev_row)
            db.flush()

            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            decision_id = uuid4()
            policy_ver_id_str = (
                bound_policy_ver.policy_version_id if bound_policy_ver else None
            )
            policy_id_str = bound_policy_doc.policy_id if bound_policy_doc else "unavailable"
            policy_ver_num = bound_policy_doc.version if bound_policy_doc else 0

            dec_row = DecisionModel(
                decision_id=str(decision_id),
                event_id=str(event.event_id),
                action_id=action_id,
                tenant_id=event.tenant_id,
                call_id=str(event.call_id),
                agent_id=event.agent_id,
                outcome=outcome.value,
                category=category.value,
                reason_codes=reason_codes,
                violated_invariants=violated_invariants,
                evaluated_invariants=evaluated_invariants,
                invariant_results=[r.model_dump(mode="json") for r in all_results],
                policy_id=policy_id_str,
                policy_version_id=policy_ver_id_str,
                policy_version=policy_ver_num,
                evaluated_at=now,
                evaluation_duration_ms=duration_ms,
                correlation_id=str(event.correlation_id),
                evidence_refs={
                    "auth_verified": call_state.auth.verified,
                    "consent_scopes": list(call_state.consents.keys()),
                    "sequence_no": event.sequence_no,
                },
                advisory_signals=[s.model_dump(mode="json") for s in advisory_signals],
                engine_version=settings.engine_version,
                summary=summary,
                ground_truth_outcome=ground_truth_outcome,
            )
            db.add(dec_row)
            db.flush()

            # Reserve event idempotency key in same transaction
            idempotency_service.record_key(
                db,
                tenant_id=event.tenant_id,
                scope="event",
                key=str(event.event_id),
                decision_id=str(decision_id),
                status="committed",
                response_snapshot={"decision_id": str(decision_id), "outcome": outcome.value},
            )

            decision_result = SafetyDecisionResult(
                decision_id=decision_id,
                event_id=event.event_id,
                action_id=action_id,
                tenant_id=event.tenant_id,
                call_id=event.call_id,
                agent_id=event.agent_id,
                outcome=outcome,
                category=category,
                reason_codes=reason_codes,
                violated_invariants=violated_invariants,
                evaluated_invariants=evaluated_invariants,
                invariant_results=all_results,
                policy_id=policy_id_str,
                policy_version_id=UUID(policy_ver_id_str)
                if policy_ver_id_str
                else None,
                policy_version=policy_ver_num,
                evaluated_at=now,
                evaluation_duration_ms=duration_ms,
                correlation_id=event.correlation_id,
                evidence_refs=dec_row.evidence_refs,
                advisory_signals=advisory_signals,
                engine_version=settings.engine_version,
                is_duplicate_replay=False,
                summary=summary,
            )

            # 9. Audit trail (INV-009) inside same transaction
            audit_service.append_record(
                db,
                tenant_id=event.tenant_id,
                call_id=str(event.call_id),
                agent_id=event.agent_id,
                actor_identity=actor_identity,
                action_type=f"decision.{outcome.value.lower()}",
                policy_version_id=policy_ver_id_str,
                reason_code=reason_codes[0],
                correlation_id=str(event.correlation_id),
                details={
                    "decision_id": str(decision_id),
                    "event_id": str(event.event_id),
                    "event_type": event.event_type.value,
                    "action_id": action_id,
                    "violated_invariants": violated_invariants,
                    "reason_codes": reason_codes,
                },
            )

            # 10. Incident creation on BLOCK / ESCALATE
            inc = incident_service.create_from_decision(
                db, decision=decision_result, is_demo=is_demo
            )

            # 11. Execute downstream action adapter ONLY after durable ALLOW state
            if (
                event.event_type == EventType.TOOL_CALL_PROPOSED
                and outcome == DecisionOutcome.ALLOW
                and action_id is not None
            ):
                execution_receipt = action_adapter.execute(
                    tenant_id=event.tenant_id,
                    action_id=action_id,
                    tool_name=str(event.payload.get("tool_name", "")),
                    authorized=True,
                )

            telemetry.record_decision(outcome.value, duration_ms)
            logger.info(
                f"Decision {outcome.value} for {event.event_type.value}",
                extra={
                    "correlation_id": str(event.correlation_id),
                    "tenant_id": event.tenant_id,
                    "call_id": str(event.call_id),
                    "event_id": str(event.event_id),
                    "decision_id": str(decision_id),
                },
            )
            return decision_result, execution_receipt, inc.incident_id if inc else None

    def _handle_cross_tenant_violation(
        self,
        *,
        db: Session,
        event: EventEnvelope,
        existing_call_tenant: str,
        actor_identity: str,
        now: datetime,
        t0: float,
    ) -> tuple[SafetyDecisionResult, ActionExecutionReceipt | None, str | None]:
        settings = get_settings()
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        decision_id = uuid4()
        inv_res = InvariantResult(
            invariant_id="INV-004",
            passed=False,
            recommended_outcome=DecisionOutcome.BLOCK,
            reason_code="TENANT_ISOLATION_VIOLATION",
            message=(
                f"Call {event.call_id} belongs to another tenant; "
                f"tenant '{event.tenant_id}' cannot access or mutate it."
            ),
            evidence={"event_tenant": event.tenant_id},
        )
        if db.execute(select(TenantModel).where(TenantModel.tenant_id == event.tenant_id)).scalar_one_or_none() is None:
            db.add(TenantModel(tenant_id=event.tenant_id, name=event.tenant_id, is_demo=True))
            db.flush()
        audit_service.append_record(
            db,
            tenant_id=event.tenant_id,
            call_id=str(event.call_id),
            agent_id=event.agent_id,
            actor_identity=actor_identity,
            action_type="decision.block",
            policy_version_id=None,
            reason_code="TENANT_ISOLATION_VIOLATION",
            correlation_id=str(event.correlation_id),
            details={"event_id": str(event.event_id), "blocked_cross_tenant": True},
        )
        telemetry.record_decision(DecisionOutcome.BLOCK.value, duration_ms)
        return (
            SafetyDecisionResult(
                decision_id=decision_id,
                event_id=event.event_id,
                action_id=str(event.payload.get("action_id")) if event.payload.get("action_id") else None,
                tenant_id=event.tenant_id,
                call_id=event.call_id,
                agent_id=event.agent_id,
                outcome=DecisionOutcome.BLOCK,
                category=DecisionCategory.INVARIANT_VIOLATION,
                reason_codes=["TENANT_ISOLATION_VIOLATION"],
                violated_invariants=["INV-004"],
                evaluated_invariants=["INV-004"],
                invariant_results=[inv_res],
                policy_id="tenant-isolation-guard",
                policy_version_id=None,
                policy_version=0,
                evaluated_at=now,
                evaluation_duration_ms=duration_ms,
                correlation_id=event.correlation_id,
                evidence_refs={"cross_tenant_blocked": True},
                advisory_signals=[],
                engine_version=settings.engine_version,
                summary=inv_res.message,
            ),
            None,
            None,
        )


def _classify_decision(
    outcome: DecisionOutcome, failed: list[InvariantResult], dep_healthy: bool
) -> DecisionCategory:
    if outcome == DecisionOutcome.ALLOW:
        return DecisionCategory.COMPLIANT
    if not dep_healthy or any(r.reason_code == "DEPENDENCY_UNAVAILABLE" for r in failed):
        return DecisionCategory.SYSTEM_ERROR
    if any(
        r.reason_code in ("UNKNOWN_OR_MALFORMED_ACTION", "CONSENT_MISSING", "OUT_OF_ORDER_EVENT", "SEQUENCE_GAP_DETECTED")
        for r in failed
    ):
        return DecisionCategory.UNKNOWN_STATE
    if any(r.invariant_id.startswith("INV-") for r in failed):
        return DecisionCategory.INVARIANT_VIOLATION
    return DecisionCategory.POLICY_VIOLATION


decision_service = DecisionService()
