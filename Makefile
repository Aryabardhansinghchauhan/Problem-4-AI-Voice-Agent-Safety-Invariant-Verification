.PHONY: setup run test lint typecheck migrate seed benchmark clean

setup:
	cd backend && python -m uv sync
	cd frontend && npm ci

migrate:
	cd backend && .venv/bin/alembic upgrade head

seed:
	cd backend && .venv/bin/python -m app.cli_seed

run:
	docker compose up --build

test:
	cd backend && .venv/bin/pytest -v
	cd frontend && npm test

lint:
	cd backend && .venv/bin/ruff check app tests

typecheck:
	cd backend && .venv/bin/mypy app
	cd frontend && npm run typecheck

benchmark:
	cd backend && .venv/bin/python ../benchmarks/run_benchmark.py --events 1000 --warmup 100 --repetitions 2

clean:
	docker compose down -v
	rm -f backend/aegis_local.db*
