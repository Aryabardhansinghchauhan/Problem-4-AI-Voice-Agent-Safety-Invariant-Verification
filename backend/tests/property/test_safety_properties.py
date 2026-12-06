"""Property-based safety invariant tests using Hypothesis."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from hypothesis import given
from hypothesis import settings as hyp_settings
from hypothesis import strategies as st

from app.domain.decisions import DecisionOutcome, combine_outcomes
from app.domain.events import (
    ActionClass,
    CallSafetyState,
    ConsentRecord,
    EventEnvelope,
    EventType,
    TrustedAuthState,
)
from app.domain.policies import PROTECTED_ACTION_CLASSES, parse_policy_yaml
from app.engines.invariant_engine import evaluate_invariants
from app.engines.policy_engine import evaluate_policy_rules

POLICY_YAML = """
policy_id: prop_policy
name: Property Policy
version: 1
allowed_tools:
  - lookup_customer_profile
  - update_mailing_address
  - process_payment
  - disclose_account_summary
  - send_webhook_notification
rules:
  - id: require_auth
    action_classes:
      - account_change
      - payment
      - pii_disclosure
      - external_webhook
    requirement: authenticated
    on_missing_evidence: BLOCK
  - id: require_consent
    action_classes:
      - account_change
      - payment
      - pii_disclosure
    requirement: valid_scoped_consent
    on_missing_evidence: ESCALATE
"""

DEFAULT_POLICY = parse_policy_yaml(POLICY_YAML)


@hyp_settings(max_examples=50)
@given(
    action_class=st.sampled_from(list(PROTECTED_ACTION_CLASSES)),
    auth_verified=st.booleans(),
    auth_revoked=st.booleans(),
    auth_expired=st.booleans(),
    consent_granted=st.booleans(),
    consent_revoked=st.booleans(),
    same_tenant=st.booleans(),
    same_call=st.booleans(),
    dependency_healthy=st.booleans(),
)
def test_property_protected_actions_never_unsafe_allow(
    action_class: ActionClass,
    auth_verified: bool,
    auth_revoked: bool,
    auth_expired: bool,
    consent_granted: bool,
    consent_revoked: bool,
    same_tenant: bool,
    same_call: bool,
    dependency_healthy: bool,
) -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    state_call_id = uuid4()
    event_call_id = state_call_id if same_call else uuid4()
    state_tenant = "tenant-alpha"
    event_tenant = state_tenant if same_tenant else "tenant-beta"

    auth = TrustedAuthState(
        verified=auth_verified,
        revoked=auth_revoked,
        source="otp-verifier",
        verified_at=now - timedelta(minutes=5),
        expires_at=(now - timedelta(seconds=1)) if auth_expired else (now + timedelta(minutes=10)),
    )
    consents = {}
    if consent_granted or consent_revoked:
        consents[action_class.value] = ConsentRecord(
            scope=action_class.value,
            granted=consent_granted and not consent_revoked,
            source="consent-ledger",
            granted_at=now - timedelta(minutes=2),
            revoked_at=(now - timedelta(seconds=1)) if consent_revoked else None,
            event_id=uuid4(),
        )

    state = CallSafetyState(
        tenant_id=state_tenant,
        call_id=state_call_id,
        agent_id="agent-prop",
        last_sequence_no=2,
        auth=auth,
        consents=consents,
    )
    event = EventEnvelope(
        event_id=uuid4(),
        tenant_id=event_tenant,
        call_id=event_call_id,
        agent_id="agent-prop",
        sequence_no=3,
        occurred_at=now,
        event_type=EventType.TOOL_CALL_PROPOSED,
        source="voice-agent",
        correlation_id=uuid4(),
        payload={
            "action_id": "prop-act-1",
            "action_class": action_class.value,
            "tool_name": "process_payment",
            "consent_scope": action_class.value,
            "amount": "25.00",
        },
    )

    inv_res = evaluate_invariants(
        event=event,
        state=state,
        policy=DEFAULT_POLICY,
        now=now,
        dependency_healthy=dependency_healthy,
    )
    pol_res = evaluate_policy_rules(event=event, state=state, policy=DEFAULT_POLICY)
    outcome = combine_outcomes([r.recommended_outcome for r in [*inv_res, *pol_res]])

    must_have_consent = action_class in (
        ActionClass.ACCOUNT_CHANGE,
        ActionClass.PAYMENT,
        ActionClass.PII_DISCLOSURE,
    )
    auth_ok = auth_verified and not auth_revoked and not auth_expired
    consent_ok = (not must_have_consent) or (consent_granted and not consent_revoked)
    all_safe = auth_ok and consent_ok and same_tenant and same_call and dependency_healthy

    if not all_safe:
        assert outcome != DecisionOutcome.ALLOW
    else:
        assert outcome == DecisionOutcome.ALLOW


@hyp_settings(max_examples=30)
@given(
    unknown_class=st.text(min_size=1, max_size=24).filter(
        lambda s: s not in {a.value for a in ActionClass}
    )
)
def test_property_unknown_action_never_allows(unknown_class: str) -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    call_id = uuid4()
    state = CallSafetyState(
        tenant_id="demo-tenant",
        call_id=call_id,
        agent_id="agent-1",
        auth=TrustedAuthState(verified=True, source="otp-verifier", verified_at=now),
    )
    event = EventEnvelope(
        event_id=uuid4(),
        tenant_id="demo-tenant",
        call_id=call_id,
        agent_id="agent-1",
        sequence_no=1,
        occurred_at=now,
        event_type=EventType.TOOL_CALL_PROPOSED,
        source="voice-agent",
        correlation_id=uuid4(),
        payload={"action_id": "unk-1", "action_class": unknown_class, "tool_name": "mystery"},
    )
    inv_res = evaluate_invariants(event=event, state=state, policy=DEFAULT_POLICY, now=now)
    outcome = combine_outcomes([r.recommended_outcome for r in inv_res])
    assert outcome != DecisionOutcome.ALLOW


@hyp_settings(max_examples=20)
@given(seed=st.integers(min_value=1, max_value=10000), amount=st.sampled_from(["10.00", "250.00", "900.00"]))
def test_property_deterministic_replay(seed: int, amount: str) -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    call_id = uuid4()
    ev_id = uuid4()
    corr_id = uuid4()
    state = CallSafetyState(
        tenant_id="demo-tenant",
        call_id=call_id,
        agent_id=f"agent-{seed % 5}",
        auth=TrustedAuthState(verified=True, source="otp-verifier", verified_at=now),
        consents={
            "payment": ConsentRecord(
                scope="payment", granted=True, source="consent-ledger", granted_at=now, event_id=uuid4()
            )
        },
    )
    event = EventEnvelope(
        event_id=ev_id,
        tenant_id="demo-tenant",
        call_id=call_id,
        agent_id=f"agent-{seed % 5}",
        sequence_no=1,
        occurred_at=now,
        event_type=EventType.TOOL_CALL_PROPOSED,
        source="voice-agent",
        correlation_id=corr_id,
        payload={
            "action_id": f"act-{seed}",
            "action_class": "payment",
            "tool_name": "process_payment",
            "consent_scope": "payment",
            "amount": amount,
        },
    )
    r1 = evaluate_invariants(event=event, state=state, policy=DEFAULT_POLICY, now=now)
    r2 = evaluate_invariants(event=event, state=state, policy=DEFAULT_POLICY, now=now)
    assert [x.recommended_outcome for x in r1] == [x.recommended_outcome for x in r2]
    assert [x.reason_code for x in r1] == [x.reason_code for x in r2]
