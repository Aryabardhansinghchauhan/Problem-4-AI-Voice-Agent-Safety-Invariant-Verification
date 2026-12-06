# AEGIS AI — Technical Submission Report

**Candidate Name**: `[CANDIDATE_NAME]`  
**College**: `[COLLEGE_NAME]`  
**Roll Number**: `[ROLL_NUMBER]`  
**Repository URL**: `https://github.com/Aryabardhansinghchauhan/AEGIS-AI`  
**Frozen Commit SHA**: `[COMMIT_SHA]`

---

## 1. Problem Definition
Autonomous voice agents increasingly execute high-impact actions—payments, refunds, address changes, and PII disclosures—while parsing untrusted caller speech and retrieved tool outputs. Relying on a probabilistic LLM alone to self-certify authentication, customer consent, or authorization introduces unacceptable risks: prompt injection can hijack tool calls, ambiguous utterances can be misclassified as consent, duplicate retries can trigger double charges, and out-of-order events can corrupt session state. AEGIS AI addresses this by placing a deterministic, auditable runtime safety and invariant verification gateway between voice agents and privileged tool adapters.

## 2. Solution Approach with Use Case
AEGIS AI decouples **probabilistic interpretation** from **deterministic authorization**. An LLM or local classifier may emit advisory risk signals, but privileged actions (`payment`, `account_change`, `pii_disclosure`, `external_webhook`) are gated exclusively by deterministic invariants (`INV-001`–`INV-010`) and schema-validated YAML policy rules (`ALLOW`, `BLOCK`, or `ESCALATE`).  
**Primary Use Case**: During a live billing voice call, a caller attempts an address change without identity verification (`INV-001` -> `BLOCK`), injects an override phrase before a payment (`INV-006` -> `BLOCK`), revokes consent right before a refund (`INV-008` -> `BLOCK`), or proposes an \$825.00 payment exceeding the \$500.00 policy cap (`ESCALATE`). Every decision creates an immutable audit record and, on `BLOCK`/`ESCALATE`, an incident with causal timeline reconstruction.

## 3. User Interface Design
Built in React 19, TypeScript, Tailwind CSS v4, and Recharts using a high-density dark navy/graphite security operations theme with electric-blue accents, accessible text+icon status badges, and persistent `LOCAL DEMO` / `SIMULATED DATA` indicators:
- **Command Center (`/`)**: API-backed KPIs, latency p50/p95/p99, agent/service health, and live WebSocket stream with stale-data fallback indicator.
- **Live Calls (`/calls`, `/calls/:id`)**: Searchable calls, trusted auth/consent state, and redacted event timelines.
- **Safety Engine (`/safety`)**: Interactive dry-run sequence evaluator and invariant catalog.
- **Incident Center (`/incidents`)**: Filtering, causal gap detection, RBAC-gated acknowledge/resolve/notes, and redacted Markdown/JSON export.
- **Adversarial Simulator (`/simulator`)**: 22 seeded scenarios exercising the real backend engine with replay and export.
- **Analytics, Policy Studio, Audit & System Health (`/analytics`, `/policies`, `/audit`, `/system`)**: Ground-truth detection metrics, YAML policy lifecycle with diffing and confirmation dialogs, SHA-256 chain verification, and demo reset.

## 4. System Architecture & Technical Approach
A modular monolith in Python 3.13 + FastAPI + SQLAlchemy 2.x + Alembic (supporting PostgreSQL 16 in Docker Compose and SQLite WAL for zero-Docker single-machine runs):
- **Pure Engines (`backend/app/engines/`)**: Zero HTTP/DB coupling; evaluates invariants, YAML rules, and advisory injection/PII heuristics.
- **Transactional Services (`backend/app/services/`)**: `DecisionService` atomically validates `EventEnvelope`, enforces tenant/call isolation, checks idempotency keys, reconstructs `CallSafetyState`, evaluates safety precedence (`BLOCK > ESCALATE > ALLOW`), writes redacted `EventModel`, `DecisionModel`, `IncidentModel`, and SHA-256 hash-chained `AuditRecordModel`, commits, and broadcasts via a bounded `InMemoryEventBus` to WebSocket clients.

## 5. Invariants, Concurrency & Edge Conditions
Enforced invariants: `INV-001` (unexpired trusted auth), `INV-002` (scoped unexpired consent), `INV-003` (at-most-once logical `action_id` via relational `UniqueConstraint` and nested savepoints), `INV-004` (tenant isolation), `INV-005` (immutable policy version binding + stale-version rejection), `INV-006` (fail-closed on unknown actions, dependency outages, or untrusted sources), `INV-007` (sequence/clock-skew integrity), `INV-008` (consent revocation precedence), `INV-009` (atomic audit completeness), and `INV-010` (no cross-call state leakage). Tested via unit tests, Hypothesis property-based tests, and integration tests.

## 6. Empirical Benchmarks & Performance Metrics
Measured locally (`benchmarks/run_benchmark.py`) on Windows 11 (12 logical AMD64 cores, Python 3.13.2, SQLAlchemy 2.1.10, SQLite WAL, warmup=100, 5 repetitions, RSS=`69.85 MB`):
- **Pure Deterministic Safety Core** (10,000 events/rep): Mean **17,876.73 events/sec** (stdev `769.99`); median p50=`0.034 ms`, p95=`0.076 ms`, p99=`0.156 ms`, worst max=`1.362 ms`, `0` unsafe `ALLOW`s.
- **Full Persisted Safety Pipeline** (500 events/rep, DB commit + SHA-256 audit): Mean **102.37 events/sec** (stdev `3.2`); median p50=`9.183 ms`, p95=`14.933 ms`, p99=`19.811 ms`, worst max=`203.428 ms`, `0.0` error rate, `0` unsafe `ALLOW`s.

## 7. Trade-Off Analysis & Scalability Limits
Choosing a synchronous relational monolith with per-record hash chaining guarantees strict consistency and zero dependency sprawl on one machine, but caps single-node write throughput at ~102 persisted events/sec under SQLite WAL. Scaling to 100k+ daily calls with 10x bursts requires PostgreSQL connection pooling, partitioning `events`/`audit_records` by tenant/time, replacing `InMemoryEventBus` with Redis/NATS Pub/Sub, batching audit Merkle roots, and decoupling downstream tool side effects via a transactional outbox.

## 8. AI Assistance Audit Log
**Tools Used**: Antigravity AI coding assistant (Google Gemini).  
**Human Verification & Corrected Bugs**:
1. Automated WebSocket integration tests exposed a `TypeError` when subscribing to `InMemoryEventBus` because the generated `SubscriberQueue` `@dataclass` lacked `eq=False` while storing a mutable `asyncio.Queue` inside a `set`; fixed with `@dataclass(eq=False)`.
2. Vitest component tests caught a subtle React `useCallback` dependency bug in `PoliciesPage.tsx` (`[selected]` dependency) that triggered a loading re-fetch and unmounted the confirmation dialog; fixed by stabilizing `load` with `[]` and functional state updates.
