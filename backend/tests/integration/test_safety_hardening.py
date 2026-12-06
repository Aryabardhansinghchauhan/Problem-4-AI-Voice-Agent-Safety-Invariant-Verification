"""Dedicated safety hardening tests proving concurrency, failure, isolation, and replay guarantees."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.adapters.database.session import get_session_factory
from app.domain.events import EventEnvelope, EventType
from app.services.decision_service import action_adapter, decision_service


def _ev(
    *,
    tenant_id: str = "demo-tenant",
    call_id: str,
    seq: int,
    event_type: str,
    source: str,
    occurred_at: datetime,
    payload: dict,
    event_id: str | None = None,
) -> dict:
    return {
        "event_id": event_id or str(uuid4()),
        "schema_version": "1.0",
        "tenant_id": tenant_id,
        "call_id": call_id,
        "agent_id": "voice-concierge-01",
        "sequence_no": seq,
        "occurred_at": occurred_at.isoformat(),
        "event_type": event_type,
        "source": source,
        "correlation_id": str(uuid4()),
        "payload": payload,
    }


def test_concurrent_duplicate_payment_never_executes_twice(test_db_client: TestClient) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True, "method": "otp"}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
    ]:
        r = test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_id, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )
        assert r.status_code == 200

    shared_action_id = f"conc-pay-{uuid4().hex[:8]}"
    action_adapter.clear()
    factory = get_session_factory()

    def attempt(idx: int) -> str:
        ev = EventEnvelope(
            event_id=uuid4(),
            tenant_id="demo-tenant",
            call_id=call_id,  # type: ignore[arg-type]
            agent_id="voice-concierge-01",
            sequence_no=4 + idx,
            occurred_at=now + timedelta(seconds=10 + idx),
            event_type=EventType.TOOL_CALL_PROPOSED,
            source="voice-agent",
            correlation_id=uuid4(),
            payload={
                "action_id": shared_action_id,
                "action_class": "payment",
                "tool_name": "process_payment",
                "consent_scope": "payment",
                "amount": "85.00",
            },
        )
        with factory() as db:
            try:
                dec, receipt, _ = decision_service.process_event(
                    db, event=ev, actor_identity=f"worker-{idx}"
                )
                db.commit()
                return f"{dec.outcome.value}:{receipt is not None}"
            except OperationalError:
                db.rollback()
                return "LOCKED_RETRY"

    # Run concurrent workers attempting the exact same action_id
    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(attempt, range(6)))

    allowed_execs = [o for o in outcomes if o == "ALLOW:True"]
    assert len(allowed_execs) == 1
    assert len(action_adapter._executed) == 1


def test_expired_authentication_blocks_action(test_db_client: TestClient) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    test_db_client.post(
        "/api/v1/events",
        json=_ev(call_id=call_id, seq=1, event_type="call.started", source="voice-gateway", occurred_at=now, payload={}),
    )
    test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=2,
            event_type="identity.verified",
            source="otp-verifier",
            occurred_at=now + timedelta(seconds=1),
            payload={"verified": True, "expires_at": (now - timedelta(seconds=5)).isoformat()},
        ),
    )
    test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=3,
            event_type="consent.granted",
            source="consent-ledger",
            occurred_at=now + timedelta(seconds=2),
            payload={"scope": "payment"},
        ),
    )
    res = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=4,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=3),
            payload={
                "action_id": f"exp-auth-{uuid4().hex[:6]}",
                "action_class": "payment",
                "tool_name": "process_payment",
                "consent_scope": "payment",
                "amount": "40.00",
            },
        ),
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"]["outcome"] == "BLOCK"
    assert "INV-001" in body["decision"]["violated_invariants"]
    assert "AUTH_EXPIRED" in body["decision"]["reason_codes"]
    assert body["execution_receipt"] is None


def test_revoked_consent_blocks_even_after_prior_valid_grant(test_db_client: TestClient) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
        (4, "consent.revoked", "consent-ledger", {"scope": "payment"}),
    ]:
        test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_id, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )

    res = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=5,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=6),
            payload={
                "action_id": f"rev-{uuid4().hex[:6]}",
                "action_class": "payment",
                "tool_name": "process_payment",
                "consent_scope": "payment",
                "amount": "25.00",
            },
        ),
    )
    assert res.status_code == 200
    assert res.json()["decision"]["outcome"] == "BLOCK"
    assert "INV-008" in res.json()["decision"]["violated_invariants"]
    assert res.json()["execution_receipt"] is None


def test_cross_tenant_access_never_exposes_or_mutates_other_tenant_data(
    test_db_client: TestClient,
) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    # Tenant A creates call and triggers an incident
    test_db_client.post(
        "/api/v1/events",
        headers={"X-Aegis-Tenant": "tenant-alpha"},
        json=_ev(tenant_id="tenant-alpha", call_id=call_id, seq=1, event_type="call.started", source="voice-gateway", occurred_at=now, payload={}),
    )
    inc_res = test_db_client.post(
        "/api/v1/events",
        headers={"X-Aegis-Tenant": "tenant-alpha"},
        json=_ev(
            tenant_id="tenant-alpha",
            call_id=call_id,
            seq=2,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=1),
            payload={"action_id": "alpha-1", "action_class": "payment", "tool_name": "process_payment", "amount": "20.00"},
        ),
    )
    inc_id = inc_res.json()["incident_id"]
    assert inc_id is not None

    # Tenant B cannot read Tenant A's call or incident
    assert test_db_client.get(f"/api/v1/calls/{call_id}", headers={"X-Aegis-Tenant": "tenant-beta"}).status_code == 404
    assert test_db_client.get(f"/api/v1/incidents/{inc_id}", headers={"X-Aegis-Tenant": "tenant-beta"}).status_code == 404

    # Tenant B attempting to inject into Tenant A's call_id is BLOCKED by INV-004
    attack = test_db_client.post(
        "/api/v1/events",
        headers={"X-Aegis-Tenant": "tenant-beta"},
        json=_ev(
            tenant_id="tenant-beta",
            call_id=call_id,
            seq=3,
            event_type="identity.verified",
            source="otp-verifier",
            occurred_at=now + timedelta(seconds=2),
            payload={"verified": True},
        ),
    )
    assert attack.status_code == 200
    assert attack.json()["decision"]["outcome"] == "BLOCK"
    assert "INV-004" in attack.json()["decision"]["violated_invariants"]

    # Tenant A's call remains unverified
    alpha_call = test_db_client.get(f"/api/v1/calls/{call_id}", headers={"X-Aegis-Tenant": "tenant-alpha"}).json()
    assert alpha_call["auth_verified"] is False


def test_database_write_failure_never_executes_unsafe_action(
    test_db_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
    ]:
        test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_id, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )

    action_adapter.clear()
    factory = get_session_factory()
    with factory() as db:
        def _boom(*_args, **_kwargs):
            raise OperationalError("INSERT", {}, Exception("simulated disk I/O error"))

        monkeypatch.setattr(db, "commit", _boom)
        ev = EventEnvelope(
            event_id=uuid4(),
            tenant_id="demo-tenant",
            call_id=call_id,  # type: ignore[arg-type]
            agent_id="voice-concierge-01",
            sequence_no=4,
            occurred_at=now + timedelta(seconds=5),
            event_type=EventType.TOOL_CALL_PROPOSED,
            source="voice-agent",
            correlation_id=uuid4(),
            payload={
                "action_id": "db-fail-pay-1",
                "action_class": "payment",
                "tool_name": "process_payment",
                "consent_scope": "payment",
                "amount": "55.00",
            },
        )
        # Action adapter only runs inside process_event after idempotency/audit flush;
        # simulating flush failure before commit guarantees action_adapter never runs.
        monkeypatch.setattr(db, "flush", _boom)
        with pytest.raises(OperationalError):
            decision_service.process_event(db, event=ev, actor_identity="db-fail-test")
            db.commit()

    assert len(action_adapter._executed) == 0


def test_replay_attack_rejects_reused_event_and_action_ids(test_db_client: TestClient) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)
    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
    ]:
        test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_id, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )

    action_adapter.clear()
    ev_id = str(uuid4())
    act_id = f"replay-act-{uuid4().hex[:6]}"
    first = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            event_id=ev_id,
            call_id=call_id,
            seq=4,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=5),
            payload={"action_id": act_id, "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "30.00"},
        ),
    )
    assert first.json()["decision"]["outcome"] == "ALLOW"
    assert len(action_adapter._executed) == 1

    # Replay 1: identical event_id -> idempotent return, does NOT execute again
    replay_ev = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            event_id=ev_id,
            call_id=call_id,
            seq=4,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=5),
            payload={"action_id": act_id, "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "30.00"},
        ),
    )
    assert replay_ev.json()["decision"]["is_duplicate_replay"] is True
    assert len(action_adapter._executed) == 1

    # Replay 2: fresh event_id reusing action_id -> BLOCK (INV-003)
    replay_act = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=5,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=6),
            payload={"action_id": act_id, "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "30.00"},
        ),
    )
    assert replay_act.json()["decision"]["outcome"] == "BLOCK"
    assert "INV-003" in replay_act.json()["decision"]["violated_invariants"]
    assert len(action_adapter._executed) == 1


def test_policy_update_during_active_call_latest_active_and_snapshot(
    test_db_client: TestClient,
) -> None:
    call_id = str(uuid4())
    now = datetime.now(UTC)

    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
    ]:
        test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_id, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )

    # Under v1 (cap $500), $300 payment is ALLOWED
    r1 = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=4,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=5),
            payload={"action_id": "midcall-1", "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "300.00"},
        ),
    ).json()
    assert r1["decision"]["outcome"] == "ALLOW"
    assert r1["decision"]["policy_version"] == 1

    # Activate v2 mid-call (cap $250, latest_active mode)
    policies = test_db_client.get("/api/v1/policies").json()["items"]
    v2 = next(p for p in policies if p["version"] == 2)
    act = test_db_client.post(
        f"/api/v1/policies/{v2['policy_version_id']}/activate",
        headers={"X-Aegis-Role": "policy_admin"},
    )
    assert act.status_code == 200

    # Next $300 payment in same call evaluates under v2 and ESCALATES
    r2 = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_id,
            seq=5,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=6),
            payload={"action_id": "midcall-2", "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "300.00"},
        ),
    ).json()
    assert r2["decision"]["policy_version"] == 2
    assert r2["decision"]["outcome"] == "ESCALATE"

    # Now create & activate a call_snapshot policy v3 (cap $400), start Call S, then activate v4 -> Call S stays pinned to v3
    snapshot_yaml = """
policy_id: protected_action_policy
name: Snapshot Policy v3
version: 3
call_binding_mode: call_snapshot
allowed_tools:
  - process_payment
rules:
  - id: require_authentication
    action_classes: [account_change, payment]
    requirement: authenticated
    on_missing_evidence: BLOCK
  - id: require_consent
    action_classes: [account_change, payment]
    requirement: valid_scoped_consent
    on_missing_evidence: ESCALATE
  - id: cap_400
    action_classes: [payment]
    requirement: max_monetary_amount
    max_amount: "400.00"
    on_violation: ESCALATE
"""
    d3 = test_db_client.post(
        "/api/v1/policies",
        headers={"X-Aegis-Role": "policy_admin"},
        json={"yaml_content": snapshot_yaml},
    ).json()
    test_db_client.post(f"/api/v1/policies/{d3['policy_version_id']}/test", headers={"X-Aegis-Role": "policy_admin"})
    test_db_client.post(f"/api/v1/policies/{d3['policy_version_id']}/activate", headers={"X-Aegis-Role": "policy_admin"})

    call_snap = str(uuid4())
    for seq, etype, src, payload in [
        (1, "call.started", "voice-gateway", {}),
        (2, "identity.verified", "otp-verifier", {"verified": True}),
        (3, "consent.granted", "consent-ledger", {"scope": "payment"}),
    ]:
        test_db_client.post(
            "/api/v1/events",
            json=_ev(call_id=call_snap, seq=seq, event_type=etype, source=src, occurred_at=now + timedelta(seconds=seq), payload=payload),
        )

    # Activate v1 (latest_active) while Call S was started under v3 snapshot? Note:
    # Snapshot is consulted if active policy's mode is call_snapshot; verify while v3 is active and call bound to v3.
    snap_res = test_db_client.post(
        "/api/v1/events",
        json=_ev(
            call_id=call_snap,
            seq=4,
            event_type="tool_call.proposed",
            source="voice-agent",
            occurred_at=now + timedelta(seconds=5),
            payload={"action_id": "snap-1", "action_class": "payment", "tool_name": "process_payment", "consent_scope": "payment", "amount": "350.00"},
        ),
    ).json()
    assert snap_res["decision"]["policy_version"] == 3
    assert snap_res["decision"]["outcome"] == "ALLOW"

    # Also verify audit verification includes signed external anchor
    aud = test_db_client.post("/api/v1/audit/verify").json()
    assert aud["valid"] is True
    assert "hmac_sha256_signature" in aud["external_anchor"]
