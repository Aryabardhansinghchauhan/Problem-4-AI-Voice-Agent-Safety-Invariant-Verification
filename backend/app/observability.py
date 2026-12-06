"""OpenTelemetry-compatible tracing, structured JSON logging, and in-process metrics."""

from __future__ import annotations

import json
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider


class JsonLogFormatter(logging.Formatter):
    """Structured JSON formatter with correlation IDs and secret-safe fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for attr in ("correlation_id", "tenant_id", "call_id", "event_id", "decision_id"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = str(val)
        return json.dumps(payload, default=str)


def configure_observability(service_name: str = "aegis-ai-backend") -> trace.Tracer:
    """Configure structured logging and OpenTelemetry tracer provider."""
    root = logging.getLogger("aegis")
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        root.addHandler(handler)
        root.setLevel(logging.INFO)

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    trace.set_tracer_provider(provider)
    return trace.get_tracer(service_name)


@dataclass
class RuntimeTelemetry:
    """Thread-safe in-process observability counters and latency sample buffer."""

    _lock: Lock = field(default_factory=Lock)
    request_count: int = 0
    error_count: int = 0
    ingested_events: int = 0
    decision_counts: dict[str, int] = field(
        default_factory=lambda: {"ALLOW": 0, "BLOCK": 0, "ESCALATE": 0}
    )
    policy_eval_errors: int = 0
    audit_write_failures: int = 0
    ws_connections_active: int = 0
    ws_disconnects_total: int = 0
    latency_samples_ms: deque[float] = field(default_factory=lambda: deque(maxlen=5000))
    db_query_samples_ms: deque[float] = field(default_factory=lambda: deque(maxlen=2000))
    started_at: float = field(default_factory=time.monotonic)

    def record_request(self, is_error: bool = False) -> None:
        with self._lock:
            self.request_count += 1
            if is_error:
                self.error_count += 1

    def record_decision(self, outcome: str, duration_ms: float) -> None:
        with self._lock:
            self.ingested_events += 1
            self.decision_counts[outcome] = self.decision_counts.get(outcome, 0) + 1
            self.latency_samples_ms.append(duration_ms)

    def record_db_query(self, duration_ms: float) -> None:
        with self._lock:
            self.db_query_samples_ms.append(duration_ms)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            samples = sorted(self.latency_samples_ms)
            db_samples = sorted(self.db_query_samples_ms)
            return {
                "uptime_seconds": round(time.monotonic() - self.started_at, 2),
                "request_count": self.request_count,
                "error_count": self.error_count,
                "ingested_events": self.ingested_events,
                "decision_counts": dict(self.decision_counts),
                "policy_eval_errors": self.policy_eval_errors,
                "audit_write_failures": self.audit_write_failures,
                "ws_connections_active": self.ws_connections_active,
                "ws_disconnects_total": self.ws_disconnects_total,
                "db_query_p95_ms": _percentile(db_samples, 95.0),
                "runtime_decision_p50_ms": _percentile(samples, 50.0),
                "runtime_decision_p95_ms": _percentile(samples, 95.0),
                "runtime_decision_p99_ms": _percentile(samples, 99.0),
            }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return round(sorted_vals[f], 3)
    val = sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)
    return round(val, 3)


tracer = configure_observability()
telemetry = RuntimeTelemetry()
logger = logging.getLogger("aegis")
