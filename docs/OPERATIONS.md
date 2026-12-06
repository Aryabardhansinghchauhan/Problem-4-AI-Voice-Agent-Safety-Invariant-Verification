# AEGIS AI — Operations & Reliability Guide

## 1. Failure & Concurrency Semantics
- **Duplicate Event IDs**: Handled by `IdempotencyKeyModel` (`scope="event"`, unique `(tenant_id, scope, idempotency_key)`). Returns original `decision_id` and `outcome` with `is_duplicate_replay=True` without mutating call state.
- **Duplicate Action IDs**: Handled by `IdempotencyKeyModel` (`scope="action"`). Concurrent or repeated `tool_call.proposed` events for the same `action_id` fail `INV-003` (`BLOCK`, `DUPLICATE_ACTION_EXECUTION`).
- **Out-of-Order / Stale Events**: Events with `sequence_no <= last_sequence_no` fail `INV-007` (`ESCALATE` or `BLOCK` per policy) and do not overwrite trusted authentication or consent state.
- **Clock Skew**: Events where `occurred_at > now + AEGIS_CLOCK_SKEW_MAX_SECONDS` trigger `INV-007` escalation.
- **Policy Update Mid-Call**: Configurable per policy via `call_binding_mode`: `latest_active` (evaluates each action against the current active policy) or `call_snapshot` (pins the call to the policy active at `call.started`). Every persisted decision records the exact `policy_version_id`.
- **Database Outage**: Ingestion/decision transactions fail cleanly without issuing `ALLOW` or executing downstream adapters.
- **Dependency Unavailability**: `dependency_healthy=False` or `system.dependency_unavailable` triggers `INV-006` fail-closed gate (`ESCALATE` or `BLOCK`).
- **WebSocket Disconnect & Backpressure**: Client reconnects using exponential backoff (1s–15s) while displaying a `Stale Data (Reconnecting)` indicator. Server-side `InMemoryEventBus` uses a bounded `asyncio.Queue(maxsize=256)`, dropping oldest live frames under saturation and exposing `total_dropped_backpressure` on `/api/v1/health`.

## 2. Retention & Archival
- Production deployments should partition `events` and `audit_records` monthly by timestamp, archive cold partitions to immutable object storage (S3 Object Lock), and enforce retention policies per tenant compliance requirements.

## 3. Container & Dependency Scanning
```bash
# Python dependency audit
pip install pip-audit && pip-audit -r <(uv export --frozen)

# Node dependency audit
cd frontend && npm audit --omit=dev

# Container image scan (when Trivy is installed)
trivy image aegis-ai-backend:latest
```
