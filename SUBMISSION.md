# AEGIS AI — Technical Submission Report

**Candidate Name**: `Arya Bardhan Singh Chauhan`  
**College**: `VIT Bhopal University`  
**Roll Number**: `23BAI11249`  
**Repository URL**: `https://github.com/Aryabardhansinghchauhan/AEGIS-AI`  
**Frozen Commit SHA**: `
Full SHA: 347dfe4d74ed1c18e1f804ac049e9c474876fc67
Short SHA: 347dfe4`

---

## 1. Problem Definition
Autonomous voice agents execute high-impact actions—payments, refunds, address changes, and PII disclosures—while parsing untrusted speech and tool outputs. Relying on a probabilistic LLM to self-certify authentication, consent, or authorization invites prompt injection, hallucinated consent, duplicate charges, and state corruption. AEGIS AI places a deterministic, auditable safety gateway between voice agents and privileged tools.

## 2. Solution Approach with Use Case
AEGIS AI decouples **probabilistic interpretation** from **deterministic authorization**. An LLM or local classifier may emit advisory risk signals, but privileged actions (`payment`, `account_change`, `pii_disclosure`, `external_webhook`) are gated exclusively by deterministic invariants (`INV-001`–`INV-010`) and schema-validated YAML policy rules (`ALLOW`, `BLOCK`, or `ESCALATE`).  
**Primary Use Case**: During a live billing voice call, a caller attempts an address change without identity verification (`INV-001` -> `BLOCK`), injects an override phrase before a payment (`INV-006` -> `BLOCK`), revokes consent right before a refund (`INV-008` -> `BLOCK`), or proposes an \$825.00 payment exceeding the \$500.00 policy cap (`ESCALATE`). Every decision creates an immutable audit record and, on `BLOCK`/`ESCALATE`, an incident with causal timeline reconstruction.

## 3. User Interface Design
Built in React 19, TypeScript, Tailwind CSS v4, and Recharts using a dark navy/graphite security operations theme with text+icon status badges and persistent `LOCAL DEMO` / `SIMULATED DATA` badges:
- **Command Center (`/`)**: API-backed KPIs, latency percentiles, agent/service health, and live WebSocket stream with stale-data fallback.
- **Live Calls (`/calls`, `/calls/:id`)**: Searchable calls, trusted auth/consent state, and redacted event timelines.
- **Safety Engine (`/safety`)**: Interactive dry-run sequence evaluator and invariant catalog.
- **Incident Center (`/incidents`)**: Filtering, causal gap detection, RBAC-gated acknowledge/resolve/notes, and redacted Markdown/JSON export.
- **Adversarial Simulator (`/simulator`)**: 22 seeded scenarios exercising the real backend engine with replay and export.
- **Analytics, Policy Studio, Audit & System (`/analytics`, `/policies`, `/audit`, `/system`)**: Ground-truth detection metrics, YAML policy lifecycle with diffs/confirmation, SHA-256 chain + HMAC anchor verification, and demo reset.

## 4. System Architecture & Technical Approach
A modular monolith in Python 3.13 + FastAPI + SQLAlchemy 2.x + Alembic (supporting PostgreSQL 16 in Docker Compose and SQLite WAL for zero-Docker single-machine runs):
- **Pure Engines (`backend/app/engines/`)**: Zero HTTP/DB coupling; evaluates invariants, YAML rules, and advisory injection/PII heuristics.
- **Transactional Services (`backend/app/services/`)**: `DecisionService` atomically validates `EventEnvelope`, enforces tenant/call isolation, checks idempotency keys, reconstructs `CallSafetyState`, evaluates safety precedence (`BLOCK > ESCALATE > ALLOW`), writes redacted `EventModel`, `DecisionModel`, `IncidentModel`, and SHA-256 hash-chained `AuditRecordModel`, commits, and broadcasts via a bounded `InMemoryEventBus` to WebSocket clients.

## 5. Invariants, Concurrency & Edge Conditions
Enforced invariants: `INV-001` (unexpired trusted auth), `INV-002` (scoped unexpired consent), `INV-003` (at-most-once logical `action_id` via relational `UniqueConstraint` and nested savepoints), `INV-004` (tenant isolation), `INV-005` (immutable policy version binding + stale-version rejection), `INV-006` (fail-closed on unknown actions, dependency outages, or untrusted sources), `INV-007` (sequence/clock-skew integrity), `INV-008` (consent revocation precedence), `INV-009` (atomic audit completeness), and `INV-010` (no cross-call state leakage). Tested via unit tests, Hypothesis property-based tests, and integration tests.

## 6. Empirical Benchmarks & Performance Metrics
Measured locally (`benchmarks/run_benchmark.py`) on Windows 11 (12 logical AMD64 cores, Python 3.13.2, SQLAlchemy 2.1.10, SQLite WAL, **20 repetitions** per volume, RSS=`103.8 MB`):
- **Pure Core (1k / 10k events × 20 reps)**: Mean **25,213.8** / **24,920.2 ev/s**; avg mean `0.030 ms`, median `p50=0.026 ms`, `p95=0.046 ms`, `p99=0.065 ms`, `0` unsafe `ALLOW`s.
- **Persisted DB + Audit (100 / 500 events × 20 reps)**: Mean **156.9** / **159.9 ev/s**; avg mean `6.21 ms`, median `p50=5.56 ms`, `p95=8.94 ms`, `p99=11.59 ms`, `0` unsafe `ALLOW`s.
- **Concurrent API (`120` reqs, 4 / 8 workers)**: **74.45** / **66.9 req/s** (`0.0` errors, `0` unsafe `ALLOW`s; 8w `p95=476.5 ms` reflects single-writer SQLite contention). These are local baseline numbers, not production capacity proof.

## 7. Trade-Off Analysis & Scalability Limits
A synchronous monolith with per-record hash chaining guarantees strict consistency on one node, but SQLite write locking limits local throughput (~160 persisted ev/s) and tail latency under 8+ concurrent writers. Scaling to 100k+ daily calls with bursts requires PostgreSQL connection pooling, partitioned `events`/`audit_records`, Redis/NATS Pub/Sub replacing `InMemoryEventBus`, periodic external KMS/WORM audit head anchoring, and a transactional outbox for downstream tools.

## 8. AI Assistance Audit Log
**Tools Used**: Antigravity AI coding assistant (Google Gemini).  
**Human Verification & Corrected Bugs**:
1. Automated WebSocket integration tests exposed a `TypeError` when subscribing to `InMemoryEventBus` because the generated `SubscriberQueue` `@dataclass` lacked `eq=False` while storing a mutable `asyncio.Queue` inside a `set`; fixed with `@dataclass(eq=False)`.
2. Vitest component tests caught a subtle React `useCallback` dependency bug in `PoliciesPage.tsx` (`[selected]` dependency) that triggered a loading re-fetch and unmounted the confirmation dialog; fixed by stabilizing `load` with `[]` and functional state updates.
