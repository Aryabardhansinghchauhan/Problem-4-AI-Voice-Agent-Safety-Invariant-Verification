"""Shared pytest fixtures for AEGIS AI backend tests."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.adapters.database.models import Base
from app.adapters.database.session import get_session_factory, reset_engine_for_tests
from app.api.dependencies import rate_limiter
from app.services.decision_service import action_adapter
from app.services.seed_service import seed_demo_data


@pytest.fixture()
def test_db_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    """Provide an isolated SQLite DB and FastAPI TestClient per test."""
    db_file = tmp_path / "test_aegis.db"
    engine = reset_engine_for_tests(f"sqlite+pysqlite:///{db_file}")
    Base.metadata.create_all(bind=engine)
    action_adapter.clear()
    rate_limiter.reset()

    factory = get_session_factory()
    with factory() as db:
        seed_demo_data(db, reset_existing=False)

    from app.main import create_app

    app = create_app()
    with TestClient(app) as client:
        yield client
    engine.dispose()
