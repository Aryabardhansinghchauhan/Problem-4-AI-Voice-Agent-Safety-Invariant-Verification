"""Incident and audit domain enums and models."""

from __future__ import annotations

from enum import StrEnum


class IncidentSeverity(StrEnum):
    """Incident severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    """Incident workflow statuses."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class UserRole(StrEnum):
    """RBAC roles supported by AEGIS AI."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    POLICY_ADMIN = "policy_admin"
    PLATFORM_ADMIN = "platform_admin"
