"""Authenticated, tenant-scoped WebSocket event stream with heartbeat & backpressure."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.adapters.event_bus.memory_bus import event_bus
from app.api.dependencies import decode_access_token
from app.config import get_settings
from app.observability import telemetry

router = APIRouter(tags=["realtime"])


@router.websocket("/stream/events")
async def stream_events(
    websocket: WebSocket,
    token: str | None = Query(default=None),
    tenant_id: str = Query(default="demo-tenant"),
) -> None:
    settings = get_settings()

    if token:
        try:
            ctx = decode_access_token(token)
            resolved_tenant = ctx.tenant_id
        except Exception:
            await websocket.close(code=4401, reason="Invalid authentication token")
            return
    elif settings.demo_mode:
        resolved_tenant = tenant_id
    else:
        await websocket.close(code=4401, reason="Authentication token required")
        return

    await websocket.accept()
    sub = await event_bus.subscribe(resolved_tenant)
    telemetry.ws_connections_active += 1

    try:
        await websocket.send_json(
            {
                "type": "connection_ready",
                "tenant_id": resolved_tenant,
                "queue_maxsize": settings.ws_queue_maxsize,
                "heartbeat_interval_seconds": 15,
                "reconnect_guidance": "Reconnect with exponential backoff (1s-15s) and fetch missed events via REST /api/v1/decisions.",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )

        while True:
            try:
                msg = await asyncio.wait_for(sub.queue.get(), timeout=15.0)
                await websocket.send_json(msg)
            except TimeoutError:
                await websocket.send_json(
                    {
                        "type": "heartbeat",
                        "timestamp": datetime.now(UTC).isoformat(),
                        "dropped_backpressure": sub.dropped_count,
                    }
                )
    except WebSocketDisconnect:
        pass
    finally:
        telemetry.ws_connections_active = max(0, telemetry.ws_connections_active - 1)
        telemetry.ws_disconnects_total += 1
        await event_bus.unsubscribe(sub)
