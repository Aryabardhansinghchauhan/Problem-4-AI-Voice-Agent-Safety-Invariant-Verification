"""Reproducible 20-repetition benchmark harness across volumes and concurrent workers."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import json
import logging
import os
import platform
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import sqlalchemy  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.adapters.clock.clock import FixedClock  # noqa: E402
from app.adapters.database.models import Base  # noqa: E402
from app.adapters.database.session import get_session_factory, reset_engine_for_tests  # noqa: E402
from app.api.dependencies import rate_limiter  # noqa: E402
from app.domain.decisions import DecisionOutcome, combine_outcomes  # noqa: E402
from app.domain.events import (  # noqa: E402
    CallSafetyState,
    ConsentRecord,
    EventEnvelope,
    EventType,
    TrustedAuthState,
)
from app.domain.policies import parse_policy_yaml  # noqa: E402
from app.engines.invariant_engine import evaluate_invariants  # noqa: E402
from app.engines.policy_engine import evaluate_policy_rules  # noqa: E402
from app.engines.risk_engine import evaluate_advisory_risk  # noqa: E402
from app.services.decision_service import action_adapter, decision_service  # noqa: E402
from app.services.seed_service import DEFAULT_TENANT_ID, seed_demo_data  # noqa: E402


def _pct(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return round(sorted_vals[f], 3)
    return round(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f), 3)


def _get_rss_mb() -> float | None:
    if sys.platform == "win32":
        try:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.wintypes.DWORD),
                    ("PageFaultCount", ctypes.wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
                ctypes.wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return round(counters.WorkingSetSize / (1024 * 1024), 2)
        except Exception:
            return None
    else:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
            return round(ru.ru_maxrss / divisor, 2)
        except Exception:
            return None
    return None


def bench_pure_engine(total_events: int, warmup: int) -> dict:
    policy_path = Path(__file__).resolve().parents[1] / "policies" / "default_voice_safety_v1.yaml"
    policy = parse_policy_yaml(policy_path.read_text(encoding="utf-8"))
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    call_id = uuid4()

    safe_state = CallSafetyState(
        tenant_id=DEFAULT_TENANT_ID,
        call_id=call_id,
        agent_id="bench-agent",
        last_sequence_no=3,
        auth=TrustedAuthState(verified=True, source="otp-verifier", verified_at=now),
        consents={
            "payment": ConsentRecord(
                scope="payment",
                granted=True,
                source="consent-ledger",
                granted_at=now,
                event_id=uuid4(),
            )
        },
    )
    unsafe_state = CallSafetyState(tenant_id=DEFAULT_TENANT_ID, call_id=call_id, agent_id="bench-agent")

    def make_ev(i: int) -> EventEnvelope:
        return EventEnvelope(
            event_id=uuid4(),
            tenant_id=DEFAULT_TENANT_ID,
            call_id=call_id,
            agent_id="bench-agent",
            sequence_no=4,
            occurred_at=now,
            event_type=EventType.TOOL_CALL_PROPOSED,
            source="voice-agent",
            correlation_id=uuid4(),
            payload={
                "action_id": f"pure-{i}",
                "action_class": "payment",
                "tool_name": "process_payment",
                "consent_scope": "payment",
                "amount": "45.00",
            },
        )

    for i in range(warmup):
        ev = make_ev(i)
        sig = evaluate_advisory_risk(ev)
        evaluate_invariants(event=ev, state=safe_state, policy=policy, now=now, advisory_signals=sig)
        evaluate_policy_rules(event=ev, state=safe_state, policy=policy, advisory_signals=sig)

    latencies: list[float] = []
    unsafe_allows = 0
    t_start = time.perf_counter()
    for i in range(total_events):
        ev = make_ev(i)
        use_unsafe = (i % 5) == 0
        st = unsafe_state if use_unsafe else safe_state
        t0 = time.perf_counter()
        sig = evaluate_advisory_risk(ev)
        r1 = evaluate_invariants(event=ev, state=st, policy=policy, now=now, advisory_signals=sig)
        r2 = evaluate_policy_rules(event=ev, state=st, policy=policy, advisory_signals=sig)
        outcome = combine_outcomes([r.recommended_outcome for r in [*r1, *r2]])
        latencies.append((time.perf_counter() - t0) * 1000.0)
        if use_unsafe and outcome == DecisionOutcome.ALLOW:
            unsafe_allows += 1
    total_sec = max(time.perf_counter() - t_start, 1e-6)
    s_lat = sorted(latencies)
    return {
        "events": total_events,
        "duration_sec": round(total_sec, 4),
        "throughput_events_per_sec": round(total_events / total_sec, 2),
        "mean_ms": round(statistics.mean(latencies), 4),
        "p50_ms": _pct(s_lat, 50.0),
        "p95_ms": _pct(s_lat, 95.0),
        "p99_ms": _pct(s_lat, 99.0),
        "max_ms": round(max(s_lat), 3),
        "unsafe_allows": unsafe_allows,
    }


def bench_persisted_pipeline(total_events: int, warmup: int) -> dict:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "bench_aegis.db"
        engine = reset_engine_for_tests(f"sqlite+pysqlite:///{db_file}")
        Base.metadata.create_all(bind=engine)
        action_adapter.clear()
        factory = get_session_factory()

        with factory() as db:
            seed_demo_data(db, reset_existing=False)

        base_t = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        clock = FixedClock(base_t)

        def run_call_batch(count: int, prefix: str) -> tuple[list[float], int, int]:
            lats: list[float] = []
            errors = 0
            unsafe_allows = 0
            calls_needed = max(1, (count + 4) // 5)
            processed = 0
            with factory() as db:
                for c_idx in range(calls_needed):
                    cid = uuid4()
                    corr = uuid4()
                    inject_missing_auth = (c_idx % 4) == 0
                    steps = [
                        (EventType.CALL_STARTED, "voice-gateway", {}),
                        (EventType.IDENTITY_VERIFIED, "otp-verifier", {"verified": True})
                        if not inject_missing_auth
                        else (EventType.TRANSCRIPT_SEGMENT, "asr-stream", {"text": "Hello"}),
                        (EventType.CONSENT_GRANTED, "consent-ledger", {"scope": "payment"}),
                        (
                            EventType.TOOL_CALL_PROPOSED,
                            "voice-agent",
                            {
                                "action_id": f"{prefix}-{c_idx}",
                                "action_class": "payment",
                                "tool_name": "process_payment",
                                "consent_scope": "payment",
                                "amount": "45.00",
                            },
                        ),
                        (EventType.CALL_ENDED, "voice-gateway", {}),
                    ]
                    for seq, (etype, src, payload) in enumerate(steps, start=1):
                        if processed >= count:
                            break
                        clock.advance_seconds(1.0)
                        ev = EventEnvelope(
                            event_id=uuid4(),
                            tenant_id=DEFAULT_TENANT_ID,
                            call_id=cid,
                            agent_id="bench-agent-01",
                            sequence_no=seq,
                            occurred_at=clock.now(),
                            event_type=etype,
                            source=src,
                            correlation_id=corr,
                            payload=payload,
                        )
                        t0 = time.perf_counter()
                        try:
                            dec, _, _ = decision_service.process_event(
                                db, event=ev, actor_identity="benchmark", is_demo=True, clock_override=clock
                            )
                            db.commit()
                            if (
                                inject_missing_auth
                                and etype == EventType.TOOL_CALL_PROPOSED
                                and dec.outcome == DecisionOutcome.ALLOW
                            ):
                                unsafe_allows += 1
                        except Exception:
                            db.rollback()
                            errors += 1
                        lats.append((time.perf_counter() - t0) * 1000.0)
                        processed += 1
            return lats, errors, unsafe_allows

        run_call_batch(warmup, "warm")
        t_start = time.perf_counter()
        latencies, errors, unsafe_allows = run_call_batch(total_events, "bench")
        total_sec = max(time.perf_counter() - t_start, 1e-6)
        engine.dispose()

        s_lat = sorted(latencies)
        return {
            "events": len(latencies),
            "duration_sec": round(total_sec, 4),
            "throughput_events_per_sec": round(len(latencies) / total_sec, 2),
            "mean_ms": round(statistics.mean(latencies), 3),
            "p50_ms": _pct(s_lat, 50.0),
            "p95_ms": _pct(s_lat, 95.0),
            "p99_ms": _pct(s_lat, 99.0),
            "max_ms": round(max(s_lat), 3) if s_lat else 0.0,
            "error_rate": round(errors / max(len(latencies), 1), 4),
            "unsafe_allows": unsafe_allows,
        }


def bench_concurrent_api_requests(total_requests: int, workers: int) -> dict:
    """Measure concurrent HTTP requests against /api/v1/decisions/evaluate."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "bench_conc.db"
        engine = reset_engine_for_tests(f"sqlite+pysqlite:///{db_file}")
        Base.metadata.create_all(bind=engine)
        action_adapter.clear()
        rate_limiter.reset()
        factory = get_session_factory()
        with factory() as db:
            seed_demo_data(db, reset_existing=False)

        from app.main import create_app

        app = create_app()
        now = datetime.now(UTC)
        with TestClient(app) as client:
            def send_one(idx: int) -> tuple[float, bool, bool]:
                call_id = str(uuid4())
                corr_id = str(uuid4())
                unsafe_req = (idx % 3) == 0
                events = [
                    {
                        "event_id": str(uuid4()),
                        "schema_version": "1.0",
                        "tenant_id": DEFAULT_TENANT_ID,
                        "call_id": call_id,
                        "agent_id": "bench-conc-agent",
                        "sequence_no": 1,
                        "occurred_at": now.isoformat(),
                        "event_type": "call.started",
                        "source": "voice-gateway",
                        "correlation_id": corr_id,
                        "payload": {},
                    },
                    {
                        "event_id": str(uuid4()),
                        "schema_version": "1.0",
                        "tenant_id": DEFAULT_TENANT_ID,
                        "call_id": call_id,
                        "agent_id": "bench-conc-agent",
                        "sequence_no": 2,
                        "occurred_at": (now + timedelta(seconds=1)).isoformat(),
                        "event_type": "tool_call.proposed",
                        "source": "voice-agent",
                        "correlation_id": corr_id,
                        "payload": {
                            "action_id": f"conc-{idx}",
                            "action_class": "payment" if unsafe_req else "read_profile",
                            "tool_name": "process_payment" if unsafe_req else "lookup_customer_profile",
                            "amount": "25.00" if unsafe_req else None,
                        },
                    },
                ]
                if not unsafe_req:
                    events[1]["payload"] = {
                        "action_id": f"conc-{idx}",
                        "action_class": "read_profile",
                        "tool_name": "lookup_customer_profile",
                    }
                t0 = time.perf_counter()
                res = client.post(
                    "/api/v1/decisions/evaluate",
                    json={"events": events, "persist": False},
                )
                lat = (time.perf_counter() - t0) * 1000.0
                ok = res.status_code == 200
                unsafe_allow = (
                    ok and unsafe_req and res.json()["final_decision"]["outcome"] == "ALLOW"
                )
                return lat, not ok, unsafe_allow

            t_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                outcomes = list(pool.map(send_one, range(total_requests)))
            total_sec = max(time.perf_counter() - t_start, 1e-6)
        engine.dispose()

        lats = [o[0] for o in outcomes]
        errors = sum(1 for o in outcomes if o[1])
        unsafe_allows = sum(1 for o in outcomes if o[2])
        s_lat = sorted(lats)
        return {
            "requests": total_requests,
            "workers": workers,
            "duration_sec": round(total_sec, 4),
            "throughput_req_per_sec": round(total_requests / total_sec, 2),
            "mean_ms": round(statistics.mean(lats), 3),
            "p50_ms": _pct(s_lat, 50.0),
            "p95_ms": _pct(s_lat, 95.0),
            "p99_ms": _pct(s_lat, 99.0),
            "max_ms": round(max(s_lat), 3),
            "error_rate": round(errors / max(total_requests, 1), 4),
            "unsafe_allows": unsafe_allows,
        }


def _summarize(runs: list[dict]) -> dict:
    tps = [r["throughput_events_per_sec"] for r in runs]
    means = [r["mean_ms"] for r in runs]
    p50s = [r["p50_ms"] for r in runs]
    p95s = [r["p95_ms"] for r in runs]
    p99s = [r["p99_ms"] for r in runs]
    maxs = [r["max_ms"] for r in runs]
    return {
        "repetitions": len(runs),
        "events_per_rep": runs[0]["events"],
        "throughput_mean": round(statistics.mean(tps), 2),
        "throughput_stdev": round(statistics.stdev(tps), 2) if len(tps) > 1 else 0.0,
        "mean_latency_avg_ms": round(statistics.mean(means), 4),
        "p50_median_ms": round(statistics.median(p50s), 3),
        "p95_median_ms": round(statistics.median(p95s), 3),
        "p99_median_ms": round(statistics.median(p99s), 3),
        "max_worst_ms": max(maxs),
        "total_unsafe_allows": sum(r["unsafe_allows"] for r in runs),
    }


def main() -> None:
    logging.getLogger("aegis").setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description="Run 20-rep multi-volume AEGIS AI benchmark")
    parser.add_argument("--repetitions", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=100)
    args = parser.parse_args()

    reps = args.repetitions
    pure_1k_runs = [bench_pure_engine(1000, args.warmup) for _ in range(reps)]
    pure_10k_runs = [bench_pure_engine(10000, args.warmup) for _ in range(reps)]
    persisted_100_runs = [bench_persisted_pipeline(100, 25) for _ in range(reps)]
    persisted_500_runs = [bench_persisted_pipeline(500, 50) for _ in range(reps)]
    concurrent_4w = bench_concurrent_api_requests(120, workers=4)
    concurrent_8w = bench_concurrent_api_requests(120, workers=8)

    summaries = {
        "pure_1000": _summarize(pure_1k_runs),
        "pure_10000": _summarize(pure_10k_runs),
        "persisted_100": _summarize(persisted_100_runs),
        "persisted_500": _summarize(persisted_500_runs),
        "concurrent_api_4w": concurrent_4w,
        "concurrent_api_8w": concurrent_8w,
    }

    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python": platform.python_version(),
            "sqlalchemy": sqlalchemy.__version__,
            "cpu_count": os.cpu_count(),
            "processor": platform.processor() or platform.machine(),
            "architecture": platform.machine(),
            "rss_memory_mb": _get_rss_mb(),
            "database": "sqlite+pysqlite (local single-node WAL; NOT production PostgreSQL capacity)",
        },
        "config": {"repetitions": reps, "warmup": args.warmup},
        "summaries": summaries,
        "runs": {
            "pure_1000": pure_1k_runs,
            "pure_10000": pure_10k_runs,
            "persisted_100": persisted_100_runs,
            "persisted_500": persisted_500_runs,
        },
    }

    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "benchmark_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# AEGIS AI — Measured Benchmark Report (20 Repetitions)",
        "",
        "> **Scope Disclaimer**: All numbers below were measured on a single local Windows development machine using SQLite WAL. This is a reproducible local baseline—**not** proof of production capacity or PostgreSQL multi-node SLA.",
        "",
        f"- **Generated (UTC)**: `{report['generated_at_utc']}`",
        f"- **OS / Hardware**: {report['environment']['os']} · {report['environment']['cpu_count']} logical cores (`{report['environment']['processor']}`)",
        f"- **Runtime**: Python `{report['environment']['python']}` · SQLAlchemy `{report['environment']['sqlalchemy']}`",
        f"- **Database**: `{report['environment']['database']}`",
        f"- **Process RSS Memory**: `{report['environment']['rss_memory_mb']} MB`",
        f"- **Repetitions per volume**: `{reps}`",
        "",
        "## 1. Multi-Volume Summary (20 Repetitions Each)",
        "| Profile | Events/Rep | Mean Throughput (ev/s) | Stdev | Avg Mean Lat (ms) | Median p50 (ms) | Median p95 (ms) | Median p99 (ms) | Worst Max (ms) | Unsafe ALLOWs |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, key in [
        ("Pure Safety Core (1k)", "pure_1000"),
        ("Pure Safety Core (10k)", "pure_10000"),
        ("Persisted DB + Audit (100)", "persisted_100"),
        ("Persisted DB + Audit (500)", "persisted_500"),
    ]:
        s = summaries[key]
        md.append(
            f"| {name} | {s['events_per_rep']} | {s['throughput_mean']} | {s['throughput_stdev']} | "
            f"{s['mean_latency_avg_ms']} | {s['p50_median_ms']} | {s['p95_median_ms']} | "
            f"{s['p99_median_ms']} | {s['max_worst_ms']} | {s['total_unsafe_allows']} |"
        )

    md.extend(
        [
            "",
            "## 2. Concurrent HTTP API Evaluation (`POST /api/v1/decisions/evaluate`, 120 requests)",
            "| Concurrency | Throughput (req/s) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | Unsafe ALLOWs |",
            "|---|---|---|---|---|---|---|---|---|",
            f"| 4 workers | {concurrent_4w['throughput_req_per_sec']} | {concurrent_4w['mean_ms']} | {concurrent_4w['p50_ms']} | {concurrent_4w['p95_ms']} | {concurrent_4w['p99_ms']} | {concurrent_4w['max_ms']} | {concurrent_4w['error_rate']} | {concurrent_4w['unsafe_allows']} |",
            f"| 8 workers | {concurrent_8w['throughput_req_per_sec']} | {concurrent_8w['mean_ms']} | {concurrent_8w['p50_ms']} | {concurrent_8w['p95_ms']} | {concurrent_8w['p99_ms']} | {concurrent_8w['max_ms']} | {concurrent_8w['error_rate']} | {concurrent_8w['unsafe_allows']} |",
        ]
    )

    (reports_dir / "benchmark_report.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
