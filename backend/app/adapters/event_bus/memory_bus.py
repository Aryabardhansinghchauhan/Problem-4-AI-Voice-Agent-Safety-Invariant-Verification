"""In-process bounded event bus adapter for WebSocket fan-out after DB commit."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any


@dataclass(eq=False)
class SubscriberQueue:
    """Bounded subscriber queue with drop counter for backpressure visibility."""

    tenant_id: str
    queue: asyncio.Queue[dict[str, Any]]
    dropped_count: int = 0


class InMemoryEventBus:
    """Local MVP event bus; replace with Redis/NATS/Kafka adapter for multi-worker scale."""

    def __init__(self, max_queue_size: int = 256) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: set[SubscriberQueue] = set()
        self._lock = asyncio.Lock()
        self._total_published = 0
        self._total_dropped = 0

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    @property
    def total_published(self) -> int:
        return self._total_published

    @property
    def total_dropped(self) -> int:
        return self._total_dropped

    async def subscribe(self, tenant_id: str) -> SubscriberQueue:
        sub = SubscriberQueue(
            tenant_id=tenant_id,
            queue=asyncio.Queue(maxsize=self._max_queue_size),
        )
        async with self._lock:
            self._subscribers.add(sub)
        return sub

    async def unsubscribe(self, sub: SubscriberQueue) -> None:
        async with self._lock:
            self._subscribers.discard(sub)

    async def publish(self, tenant_id: str, message: dict[str, Any]) -> None:
        """Publish message only to matching tenant subscribers using bounded queues."""
        self._total_published += 1
        async with self._lock:
            targets = [s for s in self._subscribers if s.tenant_id in (tenant_id, "*")]
        for sub in targets:
            if sub.queue.full():
                # Backpressure: drop oldest item to keep live stream fresh, record drop
                with contextlib.suppress(asyncio.QueueEmpty):
                    sub.queue.get_nowait()
                sub.dropped_count += 1
                self._total_dropped += 1
            try:
                sub.queue.put_nowait(message)
            except asyncio.QueueFull:
                sub.dropped_count += 1
                self._total_dropped += 1

    async def stream(self, sub: SubscriberQueue) -> AsyncIterator[dict[str, Any]]:
        while True:
            item = await sub.queue.get()
            yield item


event_bus = InMemoryEventBus()
