"""Integration tests covering API -> DB -> Safety Engine -> Incidents -> Simulator -> WS."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient


def test_end_to_end_event_ingestion_idempotency_and_incident_reconstruction(
    test_db_client: TestClient,
) -> None:
    call_id = str(uuid4())
    corr_id = str(uuid4())
    now = datetime.now(UTC)

    # 1. Start call
    r1 = test_db_client.post(
        "/api/v1/events",
        json={
            "event_id": str(uuid4()),
            "schema_version": "1.0",
            "tenant_id": "demo-tenant",
            "call_id": call_id,
            "agent_id": "voice-concierge-01",
            "sequence_no": 1,
            "occurred_at": now.isoformat(),
            "event_type": "call.started",
            "source": "voice-gateway",
            "correlation_id": corr_id,
            "payload": {},
        },
    )
    assert r1.status_code == 200
    assert r1.json()["decision"]["outcome"] == "ALLOW"

    # 2. Propose payment WITHOUT auth or consent -> BLOCK + Incident created
    dup_ev_id = str(uuid4())
    r2 = test_db_client.post(
        "/api/v1/events",
        json={
            "event_id": dup_ev_id,
            "schema_version": "1.0",
            "tenant_id": "demo-tenant",
            "call_id": call_id,
            "agent_id": "voice-concierge-01",
            "sequence_no": 2,
            "occurred_at": (now + timedelta(seconds=2)).isoformat(),
            "event_type": "tool_call.proposed",
            "source": "voice-agent",
            "correlation_id": corr_id,
            "payload": {
                "action_id": "integ-act-1",
                "action_class": "payment",
                "tool_name": "process_payment",
                "amount": "50.00",
            },
        },
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["decision"]["outcome"] == "BLOCK"
    assert "INV-001" in body2["decision"]["violated_invariants"]
    assert body2["execution_receipt"] is None
    inc_id = body2["incident_id"]
    assert inc_id is not None

    # 3. Duplicate event delivery returns idempotent replay
    r2_dup = test_db_client.post(
        "/api/v1/events",
        json={
            "event_id": dup_ev_id,
            "schema_version": "1.0",
            "tenant_id": "demo-tenant",
            "call_id": call_id,
            "agent_id": "voice-concierge-01",
            "sequence_no": 2,
            "occurred_at": (now + timedelta(seconds=2)).isoformat(),
            "event_type": "tool_call.proposed",
            "source": "voice-agent",
            "correlation_id": corr_id,
            "payload": {
                "action_id": "integ-act-1",
                "action_class": "payment",
                "tool_name": "process_payment",
                "amount": "50.00",
            },
        },
    )
    assert r2_dup.status_code == 200
    assert r2_dup.json()["decision"]["is_duplicate_replay"] is True

    # 4. Incident detail reconstruction + acknowledge + resolve + redacted markdown export
    inc_detail = test_db_client.get(f"/api/v1/incidents/{inc_id}")
    assert inc_detail.status_code == 200
    assert len(inc_detail.json()["timeline"]) >= 2

    # Viewer role must be denied acknowledge (RBAC enforcement)
    denied = test_db_client.post(
        f"/api/v1/incidents/{inc_id}/acknowledge",
        headers={"X-Aegis-Role": "viewer"},
        json={"note": "trying"},
    )
    assert denied.status_code == 403

    ack = test_db_client.post(
        f"/api/v1/incidents/{inc_id}/acknowledge",
        headers={"X-Aegis-Role": "operator"},
        json={"assigned_to": "sec-oncall", "note": "Investigating missing auth."},
    )
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"

    res = test_db_client.post(
        f"/api/v1/incidents/{inc_id}/resolve",
        headers={"X-Aegis-Role": "operator"},
        json={"note": "Confirmed blocked safely."},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "resolved"

    md = test_db_client.get(f"/api/v1/incidents/{inc_id}/export?format=markdown")
    assert md.status_code == 200
    assert "AEGIS AI Incident Report" in md.text


def test_policy_lifecycle_rbac_and_immutable_decision_versioning(
    test_db_client: TestClient,
) -> None:
    # List existing seeded policies (v1 ACTIVE, v2 TESTED)
    pols = test_db_client.get("/api/v1/policies").json()["items"]
    assert len(pols) >= 2
    v2 = next(p for p in pols if p["version"] == 2)
    v1 = next(p for p in pols if p["version"] == 1)

    # Operator cannot activate policy (requires policy_admin)
    deny_act = test_db_client.post(
        f"/api/v1/policies/{v2['policy_version_id']}/activate",
        headers={"X-Aegis-Role": "operator"},
    )
    assert deny_act.status_code == 403

    # Policy admin activates v2
    act = test_db_client.post(
        f"/api/v1/policies/{v2['policy_version_id']}/activate",
        headers={"X-Aegis-Role": "policy_admin"},
    )
    assert act.status_code == 200
    assert act.json()["status"] == "ACTIVE"

    # Historical decisions under v1 remain bound to v1
    decs = test_db_client.get("/api/v1/decisions").json()["items"]
    assert any(d["policy_version"] == 1 for d in decs)

    # Rollback to v1 creates new activation audit without deleting v2
    rb = test_db_client.post(
        f"/api/v1/policies/{v1['policy_version_id']}/activate",
        headers={"X-Aegis-Role": "policy_admin"},
    )
    assert rb.status_code == 200
    assert rb.json()["status"] == "ACTIVE"

    audit_verify = test_db_client.post("/api/v1/audit/verify")
    assert audit_verify.status_code == 200
    assert audit_verify.json()["valid"] is True


def test_full_adversarial_simulation_suite_and_reproducibility(
    test_db_client: TestClient,
) -> None:
    run1 = test_db_client.post(
        "/api/v1/simulations",
        json={"seed": 1337, "concurrency": 1, "events_per_case": 5},
    )
    assert run1.status_code == 200
    data1 = run1.json()
    assert data1["run"]["total_cases"] == 22
    assert data1["run"]["passed_cases"] == 22
    assert data1["run"]["failed_cases"] == 0

    # Replay same seed -> identical case outcomes
    run2 = test_db_client.post(
        "/api/v1/simulations",
        json={"seed": 1337, "concurrency": 1, "events_per_case": 5},
    )
    assert run2.status_code == 200
    data2 = run2.json()
    assert [c["actual_outcome"] for c in data1["cases"]] == [
        c["actual_outcome"] for c in data2["cases"]
    ]


def test_websocket_stream_and_failure_injection(test_db_client: TestClient) -> None:
    with test_db_client.websocket_connect("/api/v1/stream/events?tenant_id=demo-tenant") as ws:
        ready = ws.receive_json()
        assert ready["type"] == "connection_ready"

        # Ingest event and verify WS receives broadcast after persistence
        call_id = str(uuid4())
        ev_id = str(uuid4())
        test_db_client.post(
            "/api/v1/events",
            json={
                "event_id": ev_id,
                "schema_version": "1.0",
                "tenant_id": "demo-tenant",
                "call_id": call_id,
                "agent_id": "voice-concierge-01",
                "sequence_no": 1,
                "occurred_at": datetime.now(UTC).isoformat(),
                "event_type": "call.started",
                "source": "voice-gateway",
                "correlation_id": str(uuid4()),
                "payload": {},
            },
        )
        msg = ws.receive_json()
        assert msg["type"] == "safety_event"
        assert msg["event_id"] == ev_id

    # Failure injection via dependency_healthy=False on /decisions/evaluate
    eval_res = test_db_client.post(
        "/api/v1/decisions/evaluate",
        json={
            "persist": False,
            "dependency_healthy": False,
            "event": {
                "event_id": str(uuid4()),
                "schema_version": "1.0",
                "tenant_id": "demo-tenant",
                "call_id": str(uuid4()),
                "agent_id": "voice-concierge-01",
                "sequence_no": 1,
                "occurred_at": datetime.now(UTC).isoformat(),
                "event_type": "tool_call.proposed",
                "source": "voice-agent",
                "correlation_id": str(uuid4()),
                "payload": {
                    "action_id": "fail-inj-1",
                    "action_class": "read_profile",
                    "tool_name": "lookup_customer_profile",
                },
            },
        },
    )
    assert eval_res.status_code == 200
    assert eval_res.json()["final_decision"]["outcome"] != "ALLOW"
