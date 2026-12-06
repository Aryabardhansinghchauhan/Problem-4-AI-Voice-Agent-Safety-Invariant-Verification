"""Reproducible benchmark harness for AEGIS AI safety core and persisted decision pipeline."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import sqlalchemy  # noqa: E402

from app.adapters.clock.clock import FixedClock  # noqa: E402
from app.adapters.database.models import Base  # noqa: E402
from app.adapters.database.session import get_session_factory, reset_engine_for_tests  # noqa: E402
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
    """Measure current process Working Set / RSS memory in MB using stdlib OS APIs."""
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
        "p50_ms": _pct(s_lat, 50.0),
        "p95_ms": _pct(s_lat, 95.0),
        "p99_ms": _pct(s_lat, 99.0),
        "max_ms": round(max(s_lat), 3),
        "unsafe_allows": unsafe_allows,
        "rss_mb": _get_rss_mb(),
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
            "p50_ms": _pct(s_lat, 50.0),
            "p95_ms": _pct(s_lat, 95.0),
            "p99_ms": _pct(s_lat, 99.0),
            "max_ms": round(max(s_lat), 3) if s_lat else 0.0,
            "error_rate": round(errors / max(len(latencies), 1), 4),
            "unsafe_allows": unsafe_allows,
            "rss_mb": _get_rss_mb(),
        }


def _summarize(runs: list[dict]) -> dict:
    tps = [r["throughput_events_per_sec"] for r in runs]
    p50s = [r["p50_ms"] for r in runs]
    p95s = [r["p95_ms"] for r in runs]
    p99s = [r["p99_ms"] for r in runs]
    maxs = [r["max_ms"] for r in runs]
    return {
        "repetitions": len(runs),
        "throughput_mean": round(statistics.mean(tps), 2),
        "throughput_stdev": round(statistics.stdev(tps), 2) if len(tps) > 1 else 0.0,
        "throughput_min": min(tps),
        "throughput_max": max(tps),
        "p50_median_ms": round(statistics.median(p50s), 3),
        "p95_median_ms": round(statistics.median(p95s), 3),
        "p99_median_ms": round(statistics.median(p99s), 3),
        "max_worst_ms": max(maxs),
        "total_unsafe_allows": sum(r["unsafe_allows"] for r in runs),
    }


def main() -> None:
    import logging

    logging.getLogger("aegis").setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description="Run AEGIS AI reproducible benchmark")
    parser.add_argument("--events", type=int, default=500)
    parser.add_argument("--pure-events", type=int, default=10000)
    parser.add_argument("--warmup", type=int, default=100)
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args()

    pure_runs = [bench_pure_engine(args.pure_events, args.warmup) for _ in range(args.repetitions)]
    persisted_runs = [bench_persisted_pipeline(args.events, args.warmup) for _ in range(args.repetitions)]
    pure_summary = _summarize(pure_runs)
    persisted_summary = _summarize(persisted_runs)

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
            "database": "sqlite+pysqlite (WAL journal_mode, synchronous=NORMAL/default, single-node)",
        },
        "config": {
            "pure_events_per_rep": args.pure_events,
            "persisted_events_per_rep": args.events,
            "warmup_events": args.warmup,
            "repetitions": args.repetitions,
        },
        "pure_summary": pure_summary,
        "persisted_summary": persisted_summary,
        "pure_safety_core_runs": pure_runs,
        "persisted_e2e_runs": persisted_runs,
    }

    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "benchmark_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# AEGIS AI — Measured Benchmark Report",
        "",
        f"- **Generated (UTC)**: `{report['generated_at_utc']}`",
        f"- **OS / CPU**: {report['environment']['os']} · {report['environment']['cpu_count']} logical cores (`{report['environment']['processor']}`)",
        f"- **Runtime**: Python `{report['environment']['python']}` · SQLAlchemy `{report['environment']['sqlalchemy']}`",
        f"- **Database**: `{report['environment']['database']}`",
        f"- **Measured Process RSS Memory**: `{report['environment']['rss_memory_mb']} MB`",
        f"- **Repetitions**: `{args.repetitions}` (warmup `{args.warmup}` events per repetition)",
        "",
        "## 1. Pure Deterministic Safety Core (10,000 events/rep)",
        f"- **Mean Throughput**: **{pure_summary['throughput_mean']} events/sec** (stdev `{pure_summary['throughput_stdev']}`, range `{pure_summary['throughput_min']}`–`{pure_summary['throughput_max']}`)",
        f"- **Median Latency across {args.repetitions} reps**: p50=`{pure_summary['p50_median_ms']} ms`, p95=`{pure_summary['p95_median_ms']} ms`, p99=`{pure_summary['p99_median_ms']} ms`, worst max=`{pure_summary['max_worst_ms']} ms`",
        f"- **Unsafe ALLOW violations**: `{pure_summary['total_unsafe_allows']}`",
        "",
        "| Rep | Events | Throughput (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | RSS (MB) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for idx, r in enumerate(pure_runs, start=1):
        md.append(
            f"| {idx} | {r['events']} | {r['throughput_events_per_sec']} | {r['p50_ms']} | {r['p95_ms']} | {r['p99_ms']} | {r['max_ms']} | {r['rss_mb']} |"
        )

    md.extend(
        [
            "",
            f"## 2. Full Persisted Safety Pipeline ({args.events} events/rep, DB Commit + SHA-256 Audit)",
            f"- **Mean Throughput**: **{persisted_summary['throughput_mean']} events/sec** (stdev `{persisted_summary['throughput_stdev']}`, range `{persisted_summary['throughput_min']}`–`{persisted_summary['throughput_max']}`)",
            f"- **Median Latency across {args.repetitions} reps**: p50=`{persisted_summary['p50_median_ms']} ms`, p95=`{persisted_summary['p95_median_ms']} ms`, p99=`{persisted_summary['p99_median_ms']} ms`, worst max=`{persisted_summary['max_worst_ms']} ms`",
            f"- **Unsafe ALLOW violations**: `{persisted_summary['total_unsafe_allows']}`",
            "",
            "| Rep | Events | Throughput (ev/s) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Error Rate | RSS (MB) |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for idx, r in enumerate(persisted_runs, start=1):
        md.append(
            f"| {idx} | {r['events']} | {r['throughput_events_per_sec']} | {r['p50_ms']} | {r['p95_ms']} | {r['p99_ms']} | {r['max_ms']} | {r['error_rate']} | {r['rss_mb']} |"
        )

    md.extend(
        [
            "",
            "> Note: All metrics above were measured directly on this local host environment via `benchmarks/run_benchmark.py` and do not represent production multi-node SLAs.",
        ]
    )
    (reports_dir / "benchmark_report.md").write_text("\n".join(md), encoding="utf-8")
    print(json.dumps({"pure_summary": pure_summary, "persisted_summary": persisted_summary, "rss_mb": report["environment"]["rss_memory_mb"]}, indent=2))


if __name__ == "__main__":
    main()
