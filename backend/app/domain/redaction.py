"""Deterministic redaction utilities for transcripts, payloads, and audit exports."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY_NAMES = frozenset(
    {
        "ssn",
        "social_security_number",
        "card_number",
        "pan",
        "cvv",
        "cvc",
        "pin",
        "password",
        "secret",
        "api_key",
        "token",
        "access_token",
        "refresh_token",
        "account_number",
        "routing_number",
        "iban",
        "dob",
        "date_of_birth",
    }
)

_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
    ("card", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED:CARD]"),
    ("cvv", re.compile(r"\b(?:cvv|cvc)\s*[:=]?\s*\d{3,4}\b", re.IGNORECASE), "[REDACTED:CVV]"),
    (
        "bearer",
        re.compile(r"\b(?:Bearer\s+[A-Za-z0-9._\-]{12,}|sk-[A-Za-z0-9]{12,})\b"),
        "[REDACTED:TOKEN]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED:PHONE]",
    ),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Redact known sensitive patterns from free text and return matched categories."""
    if not text:
        return text, []
    redacted = text
    matched: list[str] = []
    for label, pattern, replacement in _PATTERNS:
        if pattern.search(redacted):
            redacted = pattern.sub(replacement, redacted)
            matched.append(label)
    return redacted, matched


def redact_mapping(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Recursively redact sensitive dictionary keys and string values."""
    redacted_fields: list[str] = []

    def _walk(obj: Any, path: str) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                key_path = f"{path}.{k}" if path else str(k)
                if str(k).lower() in SENSITIVE_KEY_NAMES:
                    out[k] = "[REDACTED]"
                    redacted_fields.append(key_path)
                else:
                    out[k] = _walk(v, key_path)
            return out
        if isinstance(obj, list):
            return [_walk(item, f"{path}[]") for item in obj]
        if isinstance(obj, str):
            clean, labels = redact_text(obj)
            if labels:
                redacted_fields.append(f"{path}({','.join(labels)})")
            return clean
        return obj

    result = _walk(data, "")
    return result, sorted(set(redacted_fields))
