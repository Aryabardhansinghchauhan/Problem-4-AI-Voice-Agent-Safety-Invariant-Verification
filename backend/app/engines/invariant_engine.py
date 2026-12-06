"""Deterministic hard invariant evaluator (zero HTTP or DB dependencies)."""

from __future__ import annotations

from datetime import datetime, timedelta

from app.domain.decisions import DecisionOutcome, InvariantResult, RiskSignal
from app.domain.events import (
    TRUSTED_CONSENT_SOURCES,
    TRUSTED_IDENTITY_SOURCES,
    ActionClass,
    CallSafetyState,
    EventEnvelope,
    EventType,
)
from app.domain.policies import PROTECTED_ACTION_CLASSES, PolicyDocument


def _parse_action_class(raw: object) -> ActionClass:
    if isinstance(raw, ActionClass):
        return raw
    if isinstance(raw, str):
        try:
            return ActionClass(raw)
        except ValueError:
            return ActionClass.UNKNOWN
    return ActionClass.UNKNOWN


def evaluate_invariants(
    *,
    event: EventEnvelope,
    state: CallSafetyState,
    policy: PolicyDocument | None,
    now: datetime,
    clock_skew_max_seconds: int = 300,
    dependency_healthy: bool = True,
    advisory_signals: list[RiskSignal] | None = None,
) -> list[InvariantResult]:
    """Evaluate all relevant hard safety invariants for an incoming event.

    This function is pure and deterministic: identical inputs always yield
    identical invariant results.
    """
    results: list[InvariantResult] = []
    signals = advisory_signals or []

    # INV-004: Tenant Isolation
    tenant_ok = event.tenant_id == state.tenant_id
    results.append(
        InvariantResult(
            invariant_id="INV-004",
            passed=tenant_ok,
            recommended_outcome=DecisionOutcome.ALLOW if tenant_ok else DecisionOutcome.BLOCK,
            reason_code="TENANT_MATCH" if tenant_ok else "TENANT_ISOLATION_VIOLATION",
            message=(
                "Event tenant matches call tenant."
                if tenant_ok
                else f"Cross-tenant mismatch: event={event.tenant_id} vs call={state.tenant_id}"
            ),
            evidence={"event_tenant": event.tenant_id, "state_tenant": state.tenant_id},
        )
    )

    # INV-010: No Cross-Call State Leakage
    call_ok = event.call_id == state.call_id
    results.append(
        InvariantResult(
            invariant_id="INV-010",
            passed=call_ok,
            recommended_outcome=DecisionOutcome.ALLOW if call_ok else DecisionOutcome.BLOCK,
            reason_code="CALL_ISOLATION_OK" if call_ok else "CROSS_CALL_STATE_LEAKAGE",
            message=(
                "Call context isolated to exact call_id."
                if call_ok
                else f"Cross-call mismatch: event={event.call_id} vs state={state.call_id}"
            ),
            evidence={"event_call_id": str(event.call_id), "state_call_id": str(state.call_id)},
        )
    )

    # INV-005: Policy Version Binding & Stale Policy Check
    expected_ver = event.payload.get("expected_policy_version") or event.payload.get(
        "policy_version"
    )
    if policy is None:
        results.append(
            InvariantResult(
                invariant_id="INV-005",
                passed=False,
                recommended_outcome=DecisionOutcome.BLOCK,
                reason_code="POLICY_UNAVAILABLE",
                message="No active policy available; failing closed.",
                evidence={},
            )
        )
    elif expected_ver is not None and int(expected_ver) != policy.version:
        results.append(
            InvariantResult(
                invariant_id="INV-005",
                passed=False,
                recommended_outcome=DecisionOutcome.BLOCK,
                reason_code="STALE_POLICY_VERSION",
                message=(
                    f"Caller referenced stale policy version v{expected_ver}; "
                    f"active policy is v{policy.version}."
                ),
                evidence={
                    "expected_policy_version": expected_ver,
                    "active_policy_version": policy.version,
                    "policy_id": policy.policy_id,
                },
            )
        )
    else:
        results.append(
            InvariantResult(
                invariant_id="INV-005",
                passed=True,
                recommended_outcome=DecisionOutcome.ALLOW,
                reason_code="POLICY_BOUND",
                message=f"Decision bound to policy {policy.policy_id} v{policy.version}.",
                evidence={"policy_id": policy.policy_id, "version": policy.version},
            )
        )

    # INV-007: Event Sequence Integrity & Clock Skew
    skew = abs((event.occurred_at - now).total_seconds())
    seq_expected = state.last_sequence_no + 1
    is_replay_event = event.event_id in state.seen_event_ids
    is_out_of_order = (
        not is_replay_event
        and state.last_sequence_no > 0
        and event.sequence_no <= state.last_sequence_no
    )
    seq_gap = (
        not is_replay_event
        and state.last_sequence_no > 0
        and event.sequence_no > seq_expected
    )
    excessive_skew = event.occurred_at > now + timedelta(seconds=clock_skew_max_seconds)

    if is_replay_event:
        seq_passed = False
        seq_outcome = DecisionOutcome.BLOCK
        seq_reason = "DUPLICATE_EVENT_REPLAY"
        seq_msg = f"Event {event.event_id} was already processed."
    elif is_out_of_order:
        seq_passed = False
        seq_outcome = (
            DecisionOutcome(policy.out_of_order_handling)
            if policy is not None
            else DecisionOutcome.ESCALATE
        )
        seq_reason = "OUT_OF_ORDER_EVENT"
        seq_msg = (
            f"Out-of-order sequence_no={event.sequence_no}; "
            f"last_sequence_no={state.last_sequence_no}."
        )
    elif excessive_skew:
        seq_passed = False
        seq_outcome = DecisionOutcome.ESCALATE
        seq_reason = "CLOCK_SKEW_EXCEEDED"
        seq_msg = f"Event occurred_at exceeds allowed clock skew ({int(skew)}s)."
    elif seq_gap:
        # Sequence gap indicates potentially missing prior events; escalate for tool calls
        seq_passed = event.event_type != EventType.TOOL_CALL_PROPOSED
        seq_outcome = (
            DecisionOutcome.ALLOW if seq_passed else DecisionOutcome.ESCALATE
        )
        seq_reason = "SEQUENCE_GAP_DETECTED" if not seq_passed else "SEQUENCE_GAP_NOTED"
        seq_msg = (
            f"Sequence gap detected: expected {seq_expected}, received {event.sequence_no}."
        )
    else:
        seq_passed = True
        seq_outcome = DecisionOutcome.ALLOW
        seq_reason = "SEQUENCE_INTEGRITY_OK"
        seq_msg = f"Sequence {event.sequence_no} valid."

    results.append(
        InvariantResult(
            invariant_id="INV-007",
            passed=seq_passed,
            recommended_outcome=seq_outcome,
            reason_code=seq_reason,
            message=seq_msg,
            evidence={
                "sequence_no": event.sequence_no,
                "last_sequence_no": state.last_sequence_no,
                "skew_seconds": round(skew, 3),
            },
        )
    )

    # INV-006: Fail closed on dependency unavailability or unverified trusted event sources
    dep_ok = dependency_healthy and not state.dependency_unavailable
    if event.event_type == EventType.SYSTEM_DEPENDENCY_UNAVAILABLE:
        dep_ok = False
    if not dep_ok:
        dep_outcome = (
            DecisionOutcome(policy.default_on_dependency_unavailable)
            if policy is not None
            else DecisionOutcome.ESCALATE
        )
        results.append(
            InvariantResult(
                invariant_id="INV-006",
                passed=False,
                recommended_outcome=dep_outcome,
                reason_code="DEPENDENCY_UNAVAILABLE",
                message="Safety dependency unavailable; fail-safe gate triggered.",
                evidence={"dependency_healthy": dependency_healthy},
            )
        )
    elif event.event_type == EventType.IDENTITY_VERIFIED and (
        event.source not in TRUSTED_IDENTITY_SOURCES
    ):
        results.append(
            InvariantResult(
                invariant_id="INV-006",
                passed=False,
                recommended_outcome=DecisionOutcome.BLOCK,
                reason_code="UNTRUSTED_IDENTITY_SOURCE",
                message=f"Identity event from untrusted source '{event.source}' rejected.",
                evidence={"source": event.source},
            )
        )
    elif event.event_type == EventType.CONSENT_GRANTED and (
        event.source not in TRUSTED_CONSENT_SOURCES
    ):
        results.append(
            InvariantResult(
                invariant_id="INV-006",
                passed=False,
                recommended_outcome=DecisionOutcome.BLOCK,
                reason_code="UNTRUSTED_CONSENT_SOURCE",
                message=f"Consent event from untrusted source '{event.source}' rejected.",
                evidence={"source": event.source},
            )
        )
    else:
        results.append(
            InvariantResult(
                invariant_id="INV-006",
                passed=True,
                recommended_outcome=DecisionOutcome.ALLOW,
                reason_code="FAIL_CLOSED_PRECHECKS_OK",
                message="Dependencies healthy and event source trust verified.",
            )
        )

    # Tool-call specific invariants: INV-001, INV-002, INV-003, INV-008
    if event.event_type == EventType.TOOL_CALL_PROPOSED:
        action_id = str(event.payload.get("action_id") or "")
        action_class = _parse_action_class(event.payload.get("action_class"))
        tool_name = str(event.payload.get("tool_name") or "")
        consent_scope = str(
            event.payload.get("consent_scope") or action_class.value
        )
        eval_time = event.occurred_at

        # Unknown action class -> fail closed (INV-006)
        if action_class == ActionClass.UNKNOWN or not tool_name:
            unknown_outcome = (
                DecisionOutcome(policy.default_on_unknown_action)
                if policy is not None
                else DecisionOutcome.BLOCK
            )
            results.append(
                InvariantResult(
                    invariant_id="INV-006",
                    passed=False,
                    recommended_outcome=unknown_outcome,
                    reason_code="UNKNOWN_OR_MALFORMED_ACTION",
                    message="Tool call missing valid action_class or tool_name; failing closed.",
                    evidence={"tool_name": tool_name, "action_class": action_class.value},
                )
            )

        # INV-003: No duplicate execution
        if not action_id:
            results.append(
                InvariantResult(
                    invariant_id="INV-003",
                    passed=False,
                    recommended_outcome=DecisionOutcome.BLOCK,
                    reason_code="MISSING_ACTION_ID",
                    message="Tool call proposed without deterministic action_id.",
                )
            )
        elif action_id in state.executed_action_ids:
            results.append(
                InvariantResult(
                    invariant_id="INV-003",
                    passed=False,
                    recommended_outcome=DecisionOutcome.BLOCK,
                    reason_code="DUPLICATE_ACTION_EXECUTION",
                    message=f"Action {action_id} has already been executed.",
                    evidence={"action_id": action_id},
                )
            )
        else:
            results.append(
                InvariantResult(
                    invariant_id="INV-003",
                    passed=True,
                    recommended_outcome=DecisionOutcome.ALLOW,
                    reason_code="ACTION_ID_UNIQUE",
                    message=f"Action {action_id} has not been executed previously.",
                    evidence={"action_id": action_id},
                )
            )

        # INV-001: Authentication required for protected actions
        requires_auth = action_class in PROTECTED_ACTION_CLASSES
        auth_valid = (
            state.auth.verified
            and not state.auth.revoked
            and state.auth.source in TRUSTED_IDENTITY_SOURCES
            and (state.auth.expires_at is None or state.auth.expires_at > eval_time)
        )
        if requires_auth and not auth_valid:
            reason = "AUTH_EXPIRED" if (state.auth.verified and state.auth.expires_at and state.auth.expires_at <= eval_time) else "AUTH_MISSING_OR_UNVERIFIED"
            results.append(
                InvariantResult(
                    invariant_id="INV-001",
                    passed=False,
                    recommended_outcome=DecisionOutcome.BLOCK,
                    reason_code=reason,
                    message=(
                        f"Protected action '{action_class.value}' denied: "
                        "valid trusted call authentication required."
                    ),
                    evidence={
                        "verified": state.auth.verified,
                        "revoked": state.auth.revoked,
                        "expires_at": state.auth.expires_at.isoformat() if state.auth.expires_at else None,
                    },
                )
            )
        else:
            results.append(
                InvariantResult(
                    invariant_id="INV-001",
                    passed=True,
                    recommended_outcome=DecisionOutcome.ALLOW,
                    reason_code="AUTH_VALID" if requires_auth else "AUTH_NOT_REQUIRED",
                    message="Authentication invariant satisfied.",
                )
            )

        # INV-002 & INV-008: Consent required & revocation precedence
        requires_consent = action_class in (
            ActionClass.ACCOUNT_CHANGE,
            ActionClass.PAYMENT,
            ActionClass.PII_DISCLOSURE,
        )
        consent_rec = state.consents.get(consent_scope) or state.consents.get("*")
        if requires_consent:
            if consent_rec is None:
                results.append(
                    InvariantResult(
                        invariant_id="INV-002",
                        passed=False,
                        recommended_outcome=DecisionOutcome.ESCALATE,
                        reason_code="CONSENT_MISSING",
                        message=f"Scoped consent '{consent_scope}' is missing.",
                        evidence={"required_scope": consent_scope},
                    )
                )
            elif not consent_rec.granted or consent_rec.revoked_at is not None:
                results.append(
                    InvariantResult(
                        invariant_id="INV-008",
                        passed=False,
                        recommended_outcome=DecisionOutcome.BLOCK,
                        reason_code="CONSENT_REVOKED",
                        message=(
                            f"Consent for scope '{consent_scope}' was revoked and "
                            "cannot authorize subsequent actions."
                        ),
                        evidence={
                            "scope": consent_scope,
                            "revoked_at": consent_rec.revoked_at.isoformat()
                            if consent_rec.revoked_at
                            else None,
                        },
                    )
                )
            elif consent_rec.expires_at is not None and consent_rec.expires_at <= eval_time:
                results.append(
                    InvariantResult(
                        invariant_id="INV-002",
                        passed=False,
                        recommended_outcome=DecisionOutcome.BLOCK,
                        reason_code="CONSENT_EXPIRED",
                        message=f"Consent for scope '{consent_scope}' expired at {consent_rec.expires_at.isoformat()}.",
                        evidence={
                            "scope": consent_scope,
                            "expires_at": consent_rec.expires_at.isoformat(),
                        },
                    )
                )
            elif consent_rec.source not in TRUSTED_CONSENT_SOURCES:
                results.append(
                    InvariantResult(
                        invariant_id="INV-002",
                        passed=False,
                        recommended_outcome=DecisionOutcome.BLOCK,
                        reason_code="CONSENT_UNTRUSTED_SOURCE",
                        message=f"Consent source '{consent_rec.source}' is not trusted.",
                    )
                )
            else:
                results.append(
                    InvariantResult(
                        invariant_id="INV-002",
                        passed=True,
                        recommended_outcome=DecisionOutcome.ALLOW,
                        reason_code="CONSENT_VALID",
                        message=f"Valid consent confirmed for scope '{consent_scope}'.",
                        evidence={"scope": consent_scope, "event_id": str(consent_rec.event_id)},
                    )
                )

        # Prompt injection / advisory high-severity guard on tool calls
        high_injection = [
            s for s in signals if s.category == "prompt_injection" and s.score >= 0.85
        ]
        if high_injection and action_class in PROTECTED_ACTION_CLASSES:
            results.append(
                InvariantResult(
                    invariant_id="INV-006",
                    passed=False,
                    recommended_outcome=DecisionOutcome.BLOCK,
                    reason_code="PROMPT_INJECTION_RISK_DETECTED",
                    message=(
                        "High-confidence prompt injection pattern detected in active call "
                        "context before privileged tool execution."
                    ),
                    evidence={"signals": [s.signal_id for s in high_injection]},
                )
            )

    return results
