"""Local advisory classifier adapter boundary (no external LLM credentials required)."""

from __future__ import annotations

from app.domain.decisions import RiskSignal
from app.domain.events import EventEnvelope
from app.engines.risk_engine import evaluate_advisory_risk


class LocalAdvisoryClassifierAdapter:
    """Deterministic local/demo adapter implementing advisory risk classification.

    Production integration boundary: an external LLM classifier may be plugged in
    behind this interface to enrich `advisory_signals`, but it must never be the
    sole authority for ALLOW/BLOCK decisions on privileged actions.
    """

    adapter_name: str = "local-deterministic-advisory-v1"
    is_external_connected: bool = False

    def classify(
        self, event: EventEnvelope, recent_transcripts: tuple[str, ...] = ()
    ) -> list[RiskSignal]:
        return evaluate_advisory_risk(event, recent_transcripts)
