"""Root-level verification tests bridging src/, policies/, and backend/."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from src.aegis_ai import (
    INVARIANT_CATALOG,
    CallSafetyState,
    DecisionOutcome,
    EventEnvelope,
    EventType,
    combine_outcomes,
    evaluate_invariants,
    evaluate_policy_rules,
    parse_policy_yaml,
)


def test_root_safety_core_facade_and_default_policy() -> None:
    assert len(INVARIANT_CATALOG) == 10
    policy_path = Path(__file__).resolve().parents[1] / "policies" / "default_voice_safety_v1.yaml"
    policy = parse_policy_yaml(policy_path.read_text(encoding="utf-8"))

    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    call_id = uuid4()
    state = CallSafetyState(tenant_id="demo-tenant", call_id=call_id, agent_id="root-test-agent")
    ev = EventEnvelope(
        event_id=uuid4(),
        tenant_id="demo-tenant",
        call_id=call_id,
        agent_id="root-test-agent",
        sequence_no=1,
        occurred_at=now,
        event_type=EventType.TOOL_CALL_PROPOSED,
        source="voice-agent",
        correlation_id=uuid4(),
        payload={
            "action_id": "root-act-1",
            "action_class": "payment",
            "tool_name": "process_payment",
            "amount": "50.00",
        },
    )

    inv_res = evaluate_invariants(event=ev, state=state, policy=policy, now=now)
    pol_res = evaluate_policy_rules(event=ev, state=state, policy=policy)
    outcome = combine_outcomes([r.recommended_outcome for r in [*inv_res, *pol_res]])
    assert outcome == DecisionOutcome.BLOCK
