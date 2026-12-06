"""Typed OpenAPI request and response schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.events import EventEnvelope


class AuthLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=180)
    tenant_id: str = Field(default="demo-tenant", min_length=2, max_length=64)
    role: Literal["viewer", "operator", "policy_admin", "platform_admin"] | None = None


class EvaluateSequenceRequest(BaseModel):
    """Accepts either a single event or an ordered sequence of events to evaluate."""

    model_config = ConfigDict(extra="forbid")

    event: EventEnvelope | None = None
    events: list[EventEnvelope] | None = None
    persist: bool = True
    dependency_healthy: bool = True


class IncidentAckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assigned_to: str | None = Field(default=None, max_length=120)
    note: str | None = Field(default=None, max_length=2000)


class IncidentResolveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Field(default=None, max_length=2000)


class IncidentNoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = Field(min_length=1, max_length=2000)


class PolicyCreateDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    yaml_content: str = Field(min_length=10, max_length=65536)


class SimulationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_ids: list[str] | None = None
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    concurrency: int = Field(default=1, ge=1, le=8)
    events_per_case: int = Field(default=5, ge=1, le=200)


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class HealthDependencyStatus(BaseModel):
    name: str
    status: str
    detail: str | None = None
    latency_ms: float | None = None


class HealthResponse(BaseModel):
    status: str
    environment: str
    demo_mode: bool
    build_version: str
    engine_version: str
    database_dialect: str
    dependencies: list[HealthDependencyStatus]
    event_bus: dict[str, Any]
    telemetry: dict[str, Any]
