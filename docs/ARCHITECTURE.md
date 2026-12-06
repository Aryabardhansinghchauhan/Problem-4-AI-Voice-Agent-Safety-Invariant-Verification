# AEGIS AI — Architecture

## 1. System Overview
AEGIS AI is an independent runtime safety and verification gateway positioned between autonomous voice agents and privileged downstream tool adapters. It evaluates structured call events deterministically before any sensitive action is authorized or executed.

```
Voice Agent / Simulator
        |
        v
Authenticated Event Ingestion API (/api/v1/events)
        |
        v
Schema Validation (Pydantic v2, strict extra=forbid, Decimal money)
        |
        v
Idempotency & Tenant/Call Isolation Gate (SQLite/PostgreSQL Unique Constraints)
        |
        v
Trusted Call State Reconstruction + Sequence Integrity Check
        |
        +--------------------+---------------------+
        |                    |                     |
        v                    v                     v
 Hard Invariant        Deterministic         Advisory Risk
 Engine (INV-001..10)  Policy Engine         Classifier (Local)
        |                    |                     |
        +--------------------+---------------------+
                             |
                             v
                Decision Gateway (BLOCK > ESCALATE > ALLOW)
                             |
              +--------------+--------------+
              |                             |
              v                             v
    Idempotent Action Adapter      Append-Only Hash-Chained Audit
    (Authorized ALLOW only)        + Incident Generator + Call State
              |                             |
              +--------------+--------------+
                             |
                             v
                   Relational DB Commit
                             |
              +--------------+--------------+
              |                             |
              v                             v
          REST API                  WebSocket Bus (InMemoryEventBus)
                                            |
                                            v
                                       React UI
```

## 2. Module Boundaries
- **Pure Safety Core (`backend/app/engines/`)**: Zero HTTP or database imports. Evaluates `CallSafetyState`, `EventEnvelope`, and `PolicyDocument` deterministically.
- **Domain & Redaction (`backend/app/domain/`)**: Canonical schemas, exact monetary `Decimal` parsing, invariant catalog, and PII/PCI pattern redaction.
- **Persistence & Adapters (`backend/app/adapters/`)**: SQLAlchemy 2.x ORM models (compatible with PostgreSQL 16 and SQLite WAL), Alembic migrations, clock injection (`SystemClock` / `FixedClock`), local advisory classifier adapter, idempotent downstream action adapter, and bounded in-memory WebSocket event bus.
- **Services (`backend/app/services/`)**: Transactional orchestration (`DecisionService`, `IngestionService`, `PolicyService`, `IncidentService`, `AuditService`, `SimulationService`, `MetricsService`, `SeedService`).
- **Frontend (`frontend/src/`)**: Thin React 19 + TypeScript + Tailwind CSS v4 + Recharts operator console with no domain/policy logic in components.

## 3. Policy Binding & State Semantics
- **Call Binding Mode**: Configurable per policy (`latest_active` default or `call_snapshot`). Every `DecisionModel` row persists the exact `policy_version_id` and `policy_version` integer used at evaluation time.
- **Trust Separation**: Transcript segments and LLM outputs never directly flip `auth_verified` or `consent_state_json`. Only events from `TRUSTED_IDENTITY_SOURCES` or `TRUSTED_CONSENT_SOURCES` mutate trusted call state, and only when sequence integrity (`INV-007`) holds.

## 4. Production Integration Boundaries
- **Database**: Local demo uses SQLite WAL by default; `compose.yaml` configures PostgreSQL 16.6 (`postgresql+psycopg`).
- **Event Bus**: `InMemoryEventBus` with bounded per-subscriber `asyncio.Queue` replaces cleanly with Redis Pub/Sub or NATS JetStream behind the `subscribe` / `publish` interface for horizontal API workers.
- **Advisory LLM Classifier**: `LocalAdvisoryClassifierAdapter` provides deterministic pattern classification without external credentials; production deployments can plug in an external model behind the same adapter while preserving deterministic gating.
- **Downstream Tool Execution**: `DemoActionAdapter` models idempotent side effects keyed by `(tenant_id, action_id)`. Production systems should pair DB authorization state with a transactional outbox and idempotent downstream API keys.
