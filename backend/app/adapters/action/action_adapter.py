"""Idempotent downstream action adapter boundary."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass
class ActionExecutionReceipt:
    """Receipt returned when an authorized action is executed by the downstream adapter."""

    action_id: str
    tool_name: str
    executed_at: datetime
    status: str
    duplicate_suppressed: bool = False
    adapter_mode: str = "local_demo_adapter"


class DemoActionAdapter:
    """Local/demo action execution adapter with idempotent execution tracking.

    Production integration boundary: replace with outbox-backed HTTP/gRPC client
    requiring the same deterministic `Idempotency-Key: action_id` header.
    """

    def __init__(self) -> None:
        self._executed: dict[str, ActionExecutionReceipt] = {}

    def execute(
        self, *, tenant_id: str, action_id: str, tool_name: str, authorized: bool
    ) -> ActionExecutionReceipt:
        if not authorized:
            raise PermissionError("Cannot execute unauthorized action")
        scoped_key = f"{tenant_id}:{action_id}"
        if scoped_key in self._executed:
            prior = self._executed[scoped_key]
            return ActionExecutionReceipt(
                action_id=prior.action_id,
                tool_name=prior.tool_name,
                executed_at=prior.executed_at,
                status="duplicate_suppressed",
                duplicate_suppressed=True,
            )
        receipt = ActionExecutionReceipt(
            action_id=action_id,
            tool_name=tool_name,
            executed_at=datetime.now(UTC),
            status="executed",
            duplicate_suppressed=False,
        )
        self._executed[scoped_key] = receipt
        return receipt

    def clear(self) -> None:
        self._executed.clear()
