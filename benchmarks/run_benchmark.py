"""Reproducible benchmark harness for AEGIS AI safety core and persisted decision pipeline."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.adapters.clock.clock import FixedClock  # noqa: E402
from app.adapters.database.models import Base  # noqa: E402
from app.adapters.database.session import get_session_factory, reset_engine_for_tests  # noqa: E402
from app.domain.decisions import DecisionOutcome, combine_outcomes  # noqa: E402
from app.domain.events import CallSafetyState, ConsentRecord, EventEnvelope, EventType, TrustedAuthState  # noqa: E402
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
    try:
        import psutil  # type: ignore

        return round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
    except Exception:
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
                scope="payment", granted=True, source="consent-ledger", granted_at=now, event_id=uuid4()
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
            # Group into 5-event calls (start, auth, consent, proposed, ended)
            calls_needed = max(1, count // 5)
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
                            if inject_missing_auth and etype == EventType.TOOL_CALL_PROPOSED and dec.outcome == DecisionOutcome.ALLOW:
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
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AEGIS AI reproducible benchmark")
    parser.add_argument("--events", type=int, default=1000)
    parser.add_argument("--pure-events", type=int, default=10000)
    parser.add_argument("--warmup", type=int, default=100)
    parser.add_argument("--repetitions", type=int, default=2)
    args = parser.parse_args()

    pure_runs = [bench_pure_engine(args.pure_events, args.warmup) for _ in range(args.repetitions)]
    persisted_runs = [bench_persisted_pipeline(args.events, args.warmup) for _ in range(args.repetitions)]

    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "architecture": platform.machine(),
            "rss_memory_mb": _get_rss_mb(),
            "database": "sqlite+pysqlite (WAL local single-node benchmark)",
        },
        "config": {
            "pure_events_per_rep": args.pure_events,
            "persisted_events_per_rep": args.events,
            "warmup_events": args.warmup,
            "repetitions": args.repetitions,
        },
        "pure_safety_core_runs": pure_runs,
        "persisted_e2e_runs": persisted_runs,
    }

    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / "benchmark_report.json"
    md_path = reports_dir / "benchmark_report.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    last_pure = pure_runs[-1]
    last_e2e = persisted_runs[-1]
    md_lines = [
        "# AEGIS AI — Measured Benchmark Report",
        "",
        f"- **Generated (UTC)**: `{report['generated_at_utc']}`",
        f"- **OS / CPU**: {report['environment']['os']} · {report['environment']['cpu_count']} logical cores ({report['environment']['architecture']})",
        f"- **Python**: `{report['environment']['python']}`",
        f"- **Database**: `{report['environment']['database']}`",
        f"- **Process RSS Memory**: `{report['environment']['rss_memory_mb']} MB`",
        "",
        "## 1. Pure Deterministic Safety Core (In-Memory Invariants + Policy + Advisory Risk)",
        f"- Events per repetition: `{args.pure_events}` (warmup `{args.warmup}`, repetitions `{args.repetitions}`)",
        f"- Throughput: **{last_pure['throughput_events_per_sec']} events/sec**",
        f"- Latency: p50=`{last_pure['p50_ms']} ms`, p95=`{last_pure['p95_ms']} ms`, p99=`{last_pure['p99_ms']} ms`, max=`{last_pure['max_ms']} ms`",
        f"- Unsafe ALLOW violations: `{last_pure['unsafe_allows']}`",
        "",
        "## 2. Full Persisted Safety Pipeline (Schema + State + Invariants + Policy + Hash-Chained Audit + DB Commit)",
        f"- Events per repetition: `{args.events}` (warmup `{args.warmup}`, repetitions `{args.repetitions}`)",
        f"- Throughput: **{last_e2e['throughput_events_per_sec']} events/sec**",
        f"- Latency: p50=`{last_e2e['p50_ms']} ms`, p95=`{last_e2e['p95_ms']} ms`, p99=`{last_e2e['p99_ms']} ms`, max=`{last_e2e['max_ms']} ms`",
        f"- Error rate: `{last_e2e['error_rate']}` · Unsafe ALLOW violations: `{last_e2e['unsafe_allows']}`",
        "",
        "> Note: These measurements are from the local single-machine test environment above and are not production SLA guarantees.",
    ]
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    print(json.dumps({"pure_last": last_pure, "persisted_last": last_e2e}, indent=2))


if __name__ == "__main__":
    main()
