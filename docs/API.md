# AEGIS AI — API Reference

Interactive OpenAPI documentation is automatically served at `http://127.0.0.1:8000/docs` when the backend is running.

All error responses use the standard envelope:
```json
{
  "error": {
    "code": "STRING_CODE",
    "message": "Human-readable error summary",
    "details": {},
    "correlation_id": "uuid"
  }
}
```

## Endpoints (`/api/v1`)
- `GET /health` — Service, database, event bus, and runtime telemetry health.
- `POST /auth/login` — Issues demo JWT bearer token (disabled when `AEGIS_DEMO_MODE=false`).
- `GET /metrics/summary?time_range=24h` — Dashboard KPIs and p50/p95/p99 latency derived from persisted samples.
- `GET /metrics/analytics?time_range=24h` — Outcome distributions, invariant counts, precision/recall/FPR/FNR (from labelled ground-truth samples only), simulation pass rate, and policy comparisons.
- `GET /agents` — Registered agents and call counts.
- `GET /invariants` — Formal catalog `INV-001`..`INV-010`.
- `GET /calls`, `GET /calls/{call_id}`, `GET /calls/{call_id}/events` — Searchable call list and ordered event timeline.
- `POST /events` — Ingests a validated `EventEnvelope`, runs safety evaluation + audit + incident creation, commits, and publishes to WebSocket subscribers.
- `POST /decisions/evaluate` — Evaluates a single event or ordered event sequence (`persist: false` for dry-run, `dependency_healthy: false` for failure injection).
- `GET /decisions` — Paginated, filterable decision log.
- `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/acknowledge`, `POST /incidents/{id}/resolve`, `POST /incidents/{id}/notes`, `GET /incidents/{id}/export?format=json|markdown` — Incident management and causal reconstruction.
- `GET /policies`, `POST /policies`, `GET /policies/diff`, `POST /policies/{id}/validate`, `POST /policies/{id}/test`, `POST /policies/{id}/activate` — Policy lifecycle and rollback.
- `GET /simulations/catalog`, `GET /simulations`, `POST /simulations`, `GET /simulations/{run_id}`, `POST /simulations/{run_id}/cancel` — Deterministic adversarial scenario simulator.
- `GET /audit`, `POST /audit/verify`, `GET /audit/export` — Audit search, SHA-256 chain verification, and redacted export.
- `POST /demo/reset` — Resets and re-seeds synthetic demo data (`platform_admin` role, `LOCAL_DEMO` only).
- `WS /stream/events` — Authenticated, tenant-scoped realtime stream with 15s heartbeat and bounded queue backpressure.
