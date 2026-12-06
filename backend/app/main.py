"""FastAPI application entrypoint for AEGIS AI."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from app.adapters.database.models import Base
from app.adapters.database.session import db_session, get_engine
from app.api.errors import (
    http_exception_handler,
    make_error_response,
    validation_exception_handler,
)
from app.api.routes import audit, calls, events, health, incidents, metrics, policies, simulations, ws
from app.config import get_settings
from app.observability import telemetry
from app.services.seed_service import seed_demo_data


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    engine = get_engine()
    # Ensure schema exists if running directly without external migration step
    Base.metadata.create_all(bind=engine)
    if settings.demo_mode:
        with db_session() as db:
            seed_demo_data(db, reset_existing=False)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AEGIS AI Safety & Verification Gateway",
        version=settings.build_version,
        description=(
            "Autonomous voice-agent runtime safety, deterministic invariant verification, "
            "policy lifecycle, adversarial simulation, and tamper-evident audit platform."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_and_telemetry_middleware(request: Request, call_next: Any) -> Response:
        correlation_id = request.headers.get("X-Correlation-ID") or str(uuid4())
        request.state.correlation_id = correlation_id

        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > settings.max_request_bytes:
            telemetry.record_request(is_error=True)
            return make_error_response(
                status_code=413,
                code="PAYLOAD_TOO_LARGE",
                message=f"Request body exceeds limit of {settings.max_request_bytes} bytes.",
                correlation_id=correlation_id,
            )

        try:
            response: Response = await call_next(request)
            telemetry.record_request(is_error=response.status_code >= 500)
        except Exception:
            telemetry.record_request(is_error=True)
            raise

        response.headers["X-Correlation-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_exception_handler(HTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_exception_handler)  # type: ignore[arg-type]

    prefix = "/api/v1"
    app.include_router(health.router, prefix=prefix)
    app.include_router(events.router, prefix=prefix)
    app.include_router(calls.router, prefix=prefix)
    app.include_router(incidents.router, prefix=prefix)
    app.include_router(policies.router, prefix=prefix)
    app.include_router(simulations.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    app.include_router(metrics.router, prefix=prefix)
    app.include_router(ws.router, prefix=prefix)

    # Serve built frontend SPA when running single-container root Dockerfile
    dist_dir_candidates = [
        Path("/app/frontend/dist"),
        Path(__file__).resolve().parents[2] / "frontend" / "dist",
    ]
    resolved_dist = next(
        (d for d in dist_dir_candidates if d.is_dir() and (d / "index.html").is_file()),
        None,
    )
    if resolved_dist is not None:
        assets_dir = resolved_dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> Response:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = resolved_dist / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(resolved_dist / "index.html")

    return app


app = create_app()
