"""Clock adapter interface and system UTC clock implementation."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol


class ClockAdapter(Protocol):
    """Protocol for deterministic clock injection in tests and simulations."""

    def now(self) -> datetime: ...


class SystemClock:
    """Production UTC system clock."""

    def now(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """Deterministic clock for tests and reproducible simulations."""

    def __init__(self, current: datetime) -> None:
        self._current = current.astimezone(UTC)

    def now(self) -> datetime:
        return self._current

    def advance_seconds(self, seconds: float) -> datetime:
        from datetime import timedelta

        self._current = self._current + timedelta(seconds=seconds)
        return self._current
