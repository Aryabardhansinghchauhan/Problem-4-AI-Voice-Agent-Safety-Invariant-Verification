"""Authentication, RBAC, tenant isolation, and rate-limiting dependencies."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock

import jwt
from fastapi import Depends, Header, HTTPException, Request

from app.config import get_settings
from app.domain.incidents import UserRole

ROLE_RANK: dict[str, int] = {
    UserRole.VIEWER.value: 1,
    UserRole.OPERATOR.value: 2,
    UserRole.POLICY_ADMIN.value: 3,
    UserRole.PLATFORM_ADMIN.value: 4,
}


@dataclass(frozen=True)
class AuthContext:
    """Authenticated caller identity, tenant scope, and role."""

    actor: str
    tenant_id: str
    role: str
    is_demo_auth: bool


def create_access_token(*, actor: str, tenant_id: str, role: str, expires_hours: int = 12) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": actor,
        "tenant_id": tenant_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=expires_hours)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> AuthContext:
    settings = get_settings()
    try:
        decoded = jwt.decode(
            token, settings.jwt_secret, algorithms=[settings.jwt_algorithm]
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=401,
            detail={"code": "INVALID_TOKEN", "message": "Invalid or expired bearer token."},
        ) from exc
    role = str(decoded.get("role", ""))
    if role not in ROLE_RANK:
        raise HTTPException(
            status_code=401,
            detail={"code": "INVALID_ROLE", "message": "Token carries an unknown role."},
        )
    return AuthContext(
        actor=str(decoded.get("sub", "unknown")),
        tenant_id=str(decoded.get("tenant_id", "demo-tenant")),
        role=role,
        is_demo_auth=settings.demo_mode,
    )


def get_auth_context(
    authorization: str | None = Header(default=None),
    x_aegis_role: str | None = Header(default=None),
    x_aegis_actor: str | None = Header(default=None),
    x_aegis_tenant: str | None = Header(default=None),
) -> AuthContext:
    """Resolve authenticated caller context.

    In non-demo environments, a signed Bearer JWT is mandatory.
    In LOCAL_DEMO mode, Bearer JWT is accepted if provided; otherwise demo headers
    (e.g. X-Aegis-Role from the demo role selector) or default demo operator are used.
    """
    settings = get_settings()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        return decode_access_token(token)

    if not settings.demo_mode:
        raise HTTPException(
            status_code=401,
            detail={
                "code": "AUTHENTICATION_REQUIRED",
                "message": "Bearer authentication token is required in non-demo environments.",
            },
        )

    role = x_aegis_role or UserRole.OPERATOR.value
    if role not in ROLE_RANK:
        raise HTTPException(
            status_code=403,
            detail={"code": "INVALID_ROLE", "message": f"Unsupported role: {role}"},
        )
    tenant_id = x_aegis_tenant or "demo-tenant"
    actor = x_aegis_actor or f"demo-{role}@aegis.local"
    return AuthContext(actor=actor, tenant_id=tenant_id, role=role, is_demo_auth=True)


def require_role(min_role: UserRole):
    """Dependency enforcing minimum RBAC role on server endpoints."""

    def _checker(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if ROLE_RANK.get(ctx.role, 0) < ROLE_RANK[min_role.value]:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "PERMISSION_DENIED",
                    "message": (
                        f"Role '{ctx.role}' lacks required privilege '{min_role.value}'."
                    ),
                    "details": {"current_role": ctx.role, "required_role": min_role.value},
                },
            )
        return ctx

    return _checker


class SlidingWindowRateLimiter:
    """Thread-safe in-process sliding-window rate limiter per route bucket and client."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit_per_minute: int) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit_per_minute:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": f"Rate limit exceeded ({limit_per_minute}/min).",
                    },
                )
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(bucket: str, limit: int):
    def _dep(request: Request) -> None:
        host = request.client.host if request.client else "unknown"
        rate_limiter.check(f"{bucket}:{host}", limit)

    return _dep
