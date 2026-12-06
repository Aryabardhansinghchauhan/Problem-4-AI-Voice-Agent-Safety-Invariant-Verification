"""Consistent error envelope and exception handlers."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


def make_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> JSONResponse:
    cid = correlation_id or str(uuid4())
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "details": details or {},
                "correlation_id": cid,
            }
        },
    )


async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    cid = getattr(request.state, "correlation_id", str(uuid4()))
    details: dict[str, Any]
    if isinstance(exc.detail, dict) and "code" in exc.detail:
        code = str(exc.detail["code"])
        msg = str(exc.detail.get("message", "Request error"))
        raw_details = exc.detail.get("details", {})
        details = raw_details if isinstance(raw_details, dict) else {"raw": raw_details}
    else:
        code = f"HTTP_{exc.status_code}"
        msg = str(exc.detail)
        details = {}
    return make_error_response(
        status_code=exc.status_code,
        code=code,
        message=msg,
        details=details,
        correlation_id=cid,
    )


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    cid = getattr(request.state, "correlation_id", str(uuid4()))
    return make_error_response(
        status_code=422,
        code="SCHEMA_VALIDATION_ERROR",
        message="Request payload failed strict schema validation.",
        details={"errors": exc.errors()},
        correlation_id=cid,
    )
