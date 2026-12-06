#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> Applying Alembic migrations..."
(cd "$ROOT_DIR/backend" && .venv/bin/alembic upgrade head && .venv/bin/python -m app.cli_seed)

echo "==> Starting backend on http://127.0.0.1:8000"
(cd "$ROOT_DIR/backend" && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000) &
BACKEND_PID=$!
trap 'kill $BACKEND_PID 2>/dev/null || true' EXIT

echo "==> Starting frontend on http://127.0.0.1:5173"
(cd "$ROOT_DIR/frontend" && npm run dev)
