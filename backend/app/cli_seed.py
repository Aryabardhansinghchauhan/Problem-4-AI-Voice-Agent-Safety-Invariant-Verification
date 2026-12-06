"""CLI helper to apply schema and seed synthetic demo data idempotently."""

from __future__ import annotations

import argparse

from app.adapters.database.models import Base
from app.adapters.database.session import db_session, get_engine
from app.services.seed_service import seed_demo_data


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed AEGIS AI synthetic demo data")
    parser.add_argument("--reset", action="store_true", help="Reset and re-seed demo data")
    args = parser.parse_args()

    Base.metadata.create_all(bind=get_engine())
    with db_session() as db:
        result = seed_demo_data(db, reset_existing=args.reset)
    print(result)


if __name__ == "__main__":
    main()
