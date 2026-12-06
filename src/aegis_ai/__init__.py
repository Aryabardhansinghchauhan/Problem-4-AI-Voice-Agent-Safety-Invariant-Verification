"""Root package facade exposing the AEGIS AI deterministic safety core."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if _BACKEND_DIR.is_dir() and str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.domain.decisions import DecisionOutcome, SafetyDecisionResult, combine_outcomes  # noqa: E402
from app.domain.events import CallSafetyState, EventEnvelope, EventType  # noqa: E402
from app.domain.invariants import INVARIANT_CATALOG  # noqa: E402
from app.domain.policies import PolicyDocument, parse_policy_yaml  # noqa: E402
from app.engines.invariant_engine import evaluate_invariants  # noqa: E402
from app.engines.policy_engine import evaluate_policy_rules  # noqa: E402
from app.engines.risk_engine import evaluate_advisory_risk  # noqa: E402

__all__ = [
    "CallSafetyState",
    "DecisionOutcome",
    "EventEnvelope",
    "EventType",
    "INVARIANT_CATALOG",
    "PolicyDocument",
    "SafetyDecisionResult",
    "combine_outcomes",
    "evaluate_advisory_risk",
    "evaluate_invariants",
    "evaluate_policy_rules",
    "parse_policy_yaml",
]
