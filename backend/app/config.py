"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for AEGIS AI."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["LOCAL_DEMO", "STAGING", "PRODUCTION"] = "LOCAL_DEMO"
    demo_mode: bool = True
    build_version: str = "0.1.0"
    engine_version: str = "aegis-core-1.0.0"

    database_url: str = "sqlite+pysqlite:///./aegis_local.db"
    jwt_secret: str = Field(
        default="local-demo-only-change-before-staging-or-production-32bytes",
        min_length=16,
    )
    audit_anchor_secret: str = Field(
        default="local-demo-audit-anchor-key-separate-from-db-in-prod",
        min_length=16,
    )
    jwt_algorithm: str = "HS256"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"

    rate_limit_ingest_per_min: int = 1200
    rate_limit_simulation_per_min: int = 120
    max_request_bytes: int = 1_048_576
    clock_skew_max_seconds: int = 300
    ws_queue_maxsize: int = 256
    simulate_dependency_failure: bool = False

    @field_validator("cors_origins")
    @classmethod
    def validate_cors(cls, v: str) -> str:
        return v.strip()

    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
