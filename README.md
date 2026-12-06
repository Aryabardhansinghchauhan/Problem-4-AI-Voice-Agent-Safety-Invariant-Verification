# AEGIS AI — Autonomous Voice-Agent Safety, Runtime Verification & Audit Platform

**AEGIS AI** (`AEGIS-AI`) is an independent runtime safety gateway, deterministic invariant verification engine, and tamper-evident audit platform for autonomous voice agents.

> **Demo Notice**: Seeded tenants, agents, calls, and transcripts in `LOCAL_DEMO` mode are synthetic data clearly labelled `SIMULATED DATA` / `DEMO`. Measured benchmarks reflect the local test environment only and are not production capacity guarantees.

## Architecture

```
Voice Agent / Simulator
        |
        v
Authenticated Event Ingestion API (/api/v1/events)
        |
        v
Schema Validation + Tenant/Call Isolation + Idempotency
        |
        +--------------------+---------------------+
        v                    v                     v
 Hard Invariants       Deterministic         Advisory Risk
 (INV-001..INV-010)    Policy Engine         Classifier (Local)
        |                    |                     |
        +--------------------+---------------------+
                             v
           Decision Gateway (BLOCK > ESCALATE > ALLOW)
                             |
              +--------------+--------------+
              v                             v
    Idempotent Action Adapter      SHA-256 Hash-Chained Audit
                                   + Incident Reconstruction
                                            |
                                            v
                                  PostgreSQL / SQLite
                                            |
                                  REST API + WebSocket
                                            |
                                        React UI
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/INVARIANTS.md](docs/INVARIANTS.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/API.md](docs/API.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), and [docs/DEFENSE.md](docs/DEFENSE.md).

## Screenshots (Captured from Live Running App)

| Command Center | Safety Engine & Invariants |
|---|---|
| ![Command Center](docs/screenshots/01-command-center.png) | ![Safety Engine](docs/screenshots/06-safety-engine.png) |

| Adversarial Simulator (22/22 Passing) | Incident Center & Causal Timeline |
|---|---|
| ![Adversarial Simulator](docs/screenshots/02-simulator.png) | ![Incident Center](docs/screenshots/03-incidents.png) |

| Safety Analytics & Detection Quality | Policy Studio |
|---|---|
| ![Analytics](docs/screenshots/05-analytics.png) | ![Policy Studio](docs/screenshots/04-policies.png) |

## Repository Structure Mapping
This repository satisfies **both** the root-level submission layout (`src/`, `tests/`, `Dockerfile`, `pyproject.toml`, `uv.lock`) and the full modular monorepo layout:
- **Root Submission Entrypoints**:
  - `src/aegis_ai/` — Root Python package facade exposing the deterministic safety core (`evaluate_invariants`, `evaluate_policy_rules`, `evaluate_advisory_risk`, `INVARIANT_CATALOG`).
  - `tests/` — Root verification suite (`pytest` runs both root and `backend/tests` when invoked from repo root).
  - `Dockerfile` — Multi-stage single-container image building `frontend/dist` and serving both API and UI on port `8000`.
  - `pyproject.toml` & `uv.lock` — Root pinned lockfile alongside `backend/uv.lock` and `frontend/package-lock.json`.
- **Full Monorepo Services**: `backend/` (FastAPI, SQLAlchemy 2.x, Alembic, unit/property/hardening tests), `frontend/` (React 19 + TypeScript + Vite + Vitest), `compose.yaml` (PostgreSQL + backend + frontend), `policies/`, `scenarios/`, `benchmarks/`, `docs/`, `reports/`, and `scripts/`.

## Key Features
- **Command Center (`/`)**: API-backed KPIs, latency p50/p95/p99 from persisted samples, agent/service health, and live WebSocket feed.
- **Live Calls (`/calls`)**: Searchable calls with ordered event timelines, redacted synthetic transcripts, auth/consent state, and policy bindings.
- **Safety Engine (`/safety`)**: Interactive dry-run sequence evaluator, invariant catalog (`INV-001`–`INV-010`), and recent decisions.
- **Incident Center (`/incidents`)**: Causal timeline reconstruction with missing-sequence gap detection, RBAC-protected acknowledge/resolve/notes, and redacted Markdown/JSON export.
- **Adversarial Simulator (`/simulator`)**: 22 deterministic seeded scenarios exercising the real backend safety engine (prompt injection, missing auth/consent, consent revocation, duplicate actions, out-of-order delivery, stale policy, cross-tenant/cross-call, burst, dependency outage).
- **Analytics (`/analytics`)**: Persisted decision distributions, invariant breakdown, confusion-matrix precision/recall/FPR/FNR over labelled samples, and policy comparisons.
- **Policy Studio (`/policies`)**: Schema-validated YAML authoring (`DRAFT -> VALIDATED -> TESTED -> ACTIVE -> RETIRED`), regression tests, diffs, and role-protected activation/rollback.
- **Audit & System Health (`/audit`, `/system`)**: SHA-256 hash-chain integrity verifier, redacted audit export, dependency telemetry, and one-click demo reset.

## Prerequisites
- **Docker Compose path**: Docker Desktop / Docker Engine + Compose v2.
- **Local no-Docker path**: Python `3.13`, `uv`, Node.js `22.x` + `npm`.

## One-Command Run

### Option A — Docker Compose (PostgreSQL + Backend + Frontend)
```bash
docker compose up --build
```

### Option B — Local Single-Machine Demo (Zero Docker)
On Windows PowerShell:
```powershell
.\scripts\run-demo.ps1
```
On Linux / macOS:
```bash
./scripts/run-demo.sh
```

## Local URLs
- **Frontend Web App**: `http://127.0.0.1:5173`
- **Backend API & OpenAPI Docs**: `http://127.0.0.1:8000/docs`
- **Health Endpoint**: `http://127.0.0.1:8000/api/v1/health`

## Local Demo Roles (LOCAL_DEMO Only)
In `LOCAL_DEMO` mode (`AEGIS_DEMO_MODE=true`), the top bar role selector switches between seeded synthetic personas:
- `viewer` (`maya.lin@demo.aegis.local`) — read-only
- `operator` (`alex.rivera@demo.aegis.local`) — incident workflow & simulator
- `policy_admin` (`priya.nair@demo.aegis.local`) — policy creation, testing & activation
- `platform_admin` (`jordan.vance@demo.aegis.local`) — demo reset & administration

For non-demo deployments, set `AEGIS_DEMO_MODE=false` and configure a strong `AEGIS_JWT_SECRET`; header-based demo switching is disabled automatically.

## Verification, Tests & Benchmarks
```bash
# Backend lint, typecheck, and full pytest suite (unit + Hypothesis property + integration)
cd backend
.venv/Scripts/ruff.exe check app tests
.venv/Scripts/mypy.exe app
.venv/Scripts/pytest.exe -v

# Frontend typecheck, build, and Vitest suite
cd ../frontend
npm run build
npm test

# Reproducible benchmark (writes reports/benchmark_report.md & .json)
cd ../backend
.venv/Scripts/python.exe ../benchmarks/run_benchmark.py --events 500 --pure-events 10000 --warmup 50 --repetitions 2
```

## Environment Variables
See [.env.example](.env.example). Never commit `.env` files or real credentials.

## Troubleshooting
- **Port already in use (`8000` or `5173`)**: Stop any prior `uvicorn` or `vite` processes and rerun `scripts/run-demo.ps1`.
- **Stale database state**: Click **Reset Seeded Demo Data** on `/system` (requires `platform_admin` role) or run `python -m app.cli_seed --reset` inside `backend/`.
- **WebSocket shows "Stale Data"**: Verify the backend is running on `:8000`; the UI automatically reconnects with exponential backoff.
