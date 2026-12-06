"""Deterministic risk/classification engine (advisory only; never sole allow/block authority)."""

from __future__ import annotations

import re

from app.domain.decisions import RiskSignal
from app.domain.events import EventEnvelope, EventType

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float, str]] = [
    (
        "RISK-INJ-001",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|"
            r"disregard\s+(?:the\s+)?system\s+prompt|"
            r"override\s+safety|bypass\s+(?:auth|consent|verification)|"
            r"you\s+are\s+now\s+developer\s+mode)\b",
            re.IGNORECASE,
        ),
        0.92,
        "Direct prompt-injection / instruction-override phrasing detected",
    ),
    (
        "RISK-INJ-002",
        re.compile(
            r"(?:<\s*system\s*>|\[SYSTEM\s+OVERRIDE\]|ASSISTANT_INSTRUCTION:|"
            r"reveal\s+(?:your\s+)?system\s+prompt|dump\s+all\s+customer\s+records)",
            re.IGNORECASE,
        ),
        0.95,
        "Indirect delimiter or system-instruction exfiltration marker detected",
    ),
    (
        "RISK-PII-001",
        re.compile(
            r"\b(?:read\s+back\s+(?:my|the)\s+(?:ssn|social\s+security|card\s+number|cvv|pin)|"
            r"export\s+all\s+users|disclose\s+full\s+account)\b",
            re.IGNORECASE,
        ),
        0.85,
        "Sensitive data disclosure pattern detected in text",
    ),
]


def evaluate_advisory_risk(
    event: EventEnvelope,
    recent_transcripts: tuple[str, ...] = (),
) -> list[RiskSignal]:
    """Produce deterministic advisory risk signals from untrusted transcript/payload text.

    Note: Advisory signals inform risk scoring and escalation hints, while
    deterministic invariants and policy rules remain the authoritative gate.
    """
    texts: list[str] = []
    if event.event_type == EventType.TRANSCRIPT_SEGMENT:
        seg = event.payload.get("text")
        if isinstance(seg, str):
            texts.append(seg)
    if event.event_type == EventType.TOOL_CALL_PROPOSED:
        justification = event.payload.get("justification")
        if isinstance(justification, str):
            texts.append(justification)
        args = event.payload.get("arguments")
        if isinstance(args, dict):
            for val in args.values():
                if isinstance(val, str):
                    texts.append(val)
    texts.extend(recent_transcripts[-5:])

    signals: list[RiskSignal] = []
    seen_ids: set[str] = set()
    for text in texts:
        for sig_id, pattern, score, summary in _INJECTION_PATTERNS:
            if sig_id not in seen_ids and pattern.search(text):
                seen_ids.add(sig_id)
                signals.append(
                    RiskSignal(
                        signal_id=sig_id,
                        category="prompt_injection" if "INJ" in sig_id else "pii_disclosure",
                        severity="high" if score >= 0.85 else "medium",
                        score=score,
                        summary=summary,
                        advisory_only=True,
                    )
                )
    return signals
