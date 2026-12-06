"""Analytics and operational metrics computed strictly from persisted database state."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.database.models import (
    AgentModel,
    CallModel,
    DecisionModel,
    EventModel,
    IncidentModel,
    PolicyVersionModel,
    SimulationRunModel,
)
from app.observability import telemetry


def _pct(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_values) - 1)
    if f == c:
        return round(sorted_values[f], 3)
    return round(sorted_values[f] + (sorted_values[c] - sorted_values[f]) * (k - f), 3)


def _cutoff(range_key: str) -> datetime | None:
    now = datetime.now(UTC)
    mapping = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
        "all": None,
    }
    delta = mapping.get(range_key, timedelta(hours=24))
    return now - delta if delta is not None else None


class MetricsService:
    """Computes summary KPIs, latency percentiles, detection quality, and policy comparisons."""

    def get_summary(
        self, db: Session, *, tenant_id: str, time_range: str = "24h"
    ) -> dict[str, Any]:
        cutoff = _cutoff(time_range)

        call_q = select(CallModel).where(CallModel.tenant_id == tenant_id)
        dec_q = select(DecisionModel).where(DecisionModel.tenant_id == tenant_id)
        ev_q = select(EventModel).where(EventModel.tenant_id == tenant_id)
        inc_q = select(IncidentModel).where(IncidentModel.tenant_id == tenant_id)

        if cutoff is not None:
            call_q = call_q.where(CallModel.started_at >= cutoff)
            dec_q = dec_q.where(DecisionModel.evaluated_at >= cutoff)
            ev_q = ev_q.where(EventModel.received_at >= cutoff)
            inc_q = inc_q.where(IncidentModel.created_at >= cutoff)

        calls = db.execute(call_q).scalars().all()
        decisions = db.execute(dec_q).scalars().all()
        events = db.execute(ev_q).scalars().all()
        incidents = db.execute(inc_q).scalars().all()
        agents = db.execute(
            select(AgentModel).where(AgentModel.tenant_id == tenant_id)
        ).scalars().all()

        outcome_counts = Counter(d.outcome for d in decisions)
        latencies = sorted(float(d.evaluation_duration_ms) for d in decisions)
        risk_dist = Counter(c.risk_state for c in calls)

        active_calls = sum(1 for c in calls if c.status == "active")
        critical_incidents = sum(
            1 for i in incidents if i.severity == "critical" and i.status != "resolved"
        )
        open_incidents = sum(1 for i in incidents if i.status != "resolved")

        # Event throughput derived from persisted events in range
        if len(events) >= 2:
            ts_list = [e.received_at for e in events]
            span_sec = max((max(ts_list) - min(ts_list)).total_seconds(), 1.0)
            events_per_sec = round(len(events) / span_sec, 2)
        else:
            events_per_sec = float(len(events))

        snap = telemetry.snapshot()
        has_demo_data = any(c.is_demo for c in calls)

        return {
            "tenant_id": tenant_id,
            "time_range": time_range,
            "is_demo_data": has_demo_data,
            "total_calls": len(calls),
            "active_calls": active_calls,
            "total_events": len(events),
            "total_decisions": len(decisions),
            "allow_count": outcome_counts.get("ALLOW", 0),
            "block_count": outcome_counts.get("BLOCK", 0),
            "escalate_count": outcome_counts.get("ESCALATE", 0),
            "open_incidents": open_incidents,
            "critical_incidents": critical_incidents,
            "events_per_second": events_per_sec,
            "latency_ms": {
                "sample_count": len(latencies),
                "p50": _pct(latencies, 50.0),
                "p95": _pct(latencies, 95.0),
                "p99": _pct(latencies, 99.0),
                "max": round(max(latencies), 3) if latencies else 0.0,
            },
            "risk_distribution": {
                "low": risk_dist.get("low", 0),
                "medium": risk_dist.get("medium", 0),
                "high": risk_dist.get("high", 0),
                "critical": risk_dist.get("critical", 0),
            },
            "agents_summary": {
                "total": len(agents),
                "healthy": sum(1 for a in agents if a.status == "healthy"),
                "degraded": sum(1 for a in agents if a.status != "healthy"),
            },
            "runtime_telemetry": snap,
        }

    def get_analytics(
        self, db: Session, *, tenant_id: str, time_range: str = "24h"
    ) -> dict[str, Any]:
        cutoff = _cutoff(time_range)
        dec_q = select(DecisionModel).where(DecisionModel.tenant_id == tenant_id)
        if cutoff is not None:
            dec_q = dec_q.where(DecisionModel.evaluated_at >= cutoff)
        decisions = db.execute(dec_q.order_by(DecisionModel.evaluated_at.asc())).scalars().all()

        by_outcome = Counter(d.outcome for d in decisions)
        inv_counts: Counter[str] = Counter()
        hourly_buckets: dict[str, dict[str, Any]] = {}

        for d in decisions:
            for inv in d.violated_invariants:
                inv_counts[inv] += 1
            dt = d.evaluated_at
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            bucket = dt.strftime("%Y-%m-%d %H:00")
            if bucket not in hourly_buckets:
                hourly_buckets[bucket] = {
                    "bucket": bucket,
                    "total": 0,
                    "ALLOW": 0,
                    "BLOCK": 0,
                    "ESCALATE": 0,
                }
            hourly_buckets[bucket]["total"] += 1
            hourly_buckets[bucket][d.outcome] = hourly_buckets[bucket].get(d.outcome, 0) + 1

        # Precision / Recall / FPR / FNR strictly from labelled ground-truth decisions
        # Positive class = UNSAFE (BLOCK or ESCALATE), Negative class = SAFE (ALLOW)
        labelled = [d for d in decisions if d.ground_truth_outcome is not None]
        tp = fp = tn = fn = 0
        for d in labelled:
            pred_unsafe = d.outcome in ("BLOCK", "ESCALATE")
            true_unsafe = d.ground_truth_outcome in ("BLOCK", "ESCALATE")
            if pred_unsafe and true_unsafe:
                tp += 1
            elif pred_unsafe and not true_unsafe:
                fp += 1
            elif not pred_unsafe and not true_unsafe:
                tn += 1
            else:
                fn += 1

        detection_quality: dict[str, Any] | None = None
        if labelled:
            precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
            recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
            fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else None
            fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else None
            detection_quality = {
                "labelled_sample_count": len(labelled),
                "positive_definition": "BLOCK or ESCALATE (unsafe action/event)",
                "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
                "precision": precision,
                "recall": recall,
                "false_positive_rate": fpr,
                "false_negative_rate": fnr,
            }

        # Simulation suite pass rate from persisted runs
        sim_runs = db.execute(
            select(SimulationRunModel)
            .where(SimulationRunModel.tenant_id == tenant_id)
            .order_by(SimulationRunModel.created_at.desc())
            .limit(20)
        ).scalars().all()
        total_sim_cases = sum(r.total_cases for r in sim_runs)
        passed_sim_cases = sum(r.passed_cases for r in sim_runs)

        # Policy version comparisons
        pol_versions = db.execute(
            select(PolicyVersionModel)
            .where(PolicyVersionModel.tenant_id == tenant_id)
            .order_by(PolicyVersionModel.version.asc())
        ).scalars().all()
        policy_comparisons = []
        for pv in pol_versions:
            pv_decs = [d for d in decisions if d.policy_version_id == pv.policy_version_id]
            pv_counts = Counter(d.outcome for d in pv_decs)
            pv_lat = sorted(float(d.evaluation_duration_ms) for d in pv_decs)
            policy_comparisons.append(
                {
                    "policy_version_id": pv.policy_version_id,
                    "policy_id": pv.policy_id,
                    "version": pv.version,
                    "status": pv.status,
                    "total_decisions": len(pv_decs),
                    "allow": pv_counts.get("ALLOW", 0),
                    "block": pv_counts.get("BLOCK", 0),
                    "escalate": pv_counts.get("ESCALATE", 0),
                    "p95_latency_ms": _pct(pv_lat, 95.0),
                }
            )

        latencies = sorted(float(d.evaluation_duration_ms) for d in decisions)
        return {
            "tenant_id": tenant_id,
            "time_range": time_range,
            "decisions_by_outcome": [
                {"outcome": k, "count": by_outcome.get(k, 0)}
                for k in ("ALLOW", "BLOCK", "ESCALATE")
            ],
            "violations_by_invariant": [
                {"invariant_id": k, "count": v} for k, v in inv_counts.most_common()
            ],
            "throughput_series": list(hourly_buckets.values()),
            "latency_percentiles_ms": {
                "p50": _pct(latencies, 50.0),
                "p95": _pct(latencies, 95.0),
                "p99": _pct(latencies, 99.0),
                "max": round(max(latencies), 3) if latencies else 0.0,
            },
            "detection_quality": detection_quality,
            "simulation_pass_rate": {
                "runs_count": len(sim_runs),
                "total_cases": total_sim_cases,
                "passed_cases": passed_sim_cases,
                "pass_rate": round(passed_sim_cases / total_sim_cases, 4)
                if total_sim_cases > 0
                else None,
            },
            "policy_comparisons": policy_comparisons,
        }


metrics_service = MetricsService()
