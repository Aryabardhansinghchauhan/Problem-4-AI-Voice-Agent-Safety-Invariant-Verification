# Multi-stage single-container build serving both FastAPI backend and built React UI
FROM node:22.14.0-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13.2-slim AS runtime
WORKDIR /app

RUN pip install --no-cache-dir uv==0.13.13

COPY backend/pyproject.toml backend/uv.lock ./backend/
RUN cd backend && uv sync --frozen --no-dev

COPY backend/ ./backend/
COPY policies/ ./policies/
COPY scenarios/ ./scenarios/
COPY src/ ./src/
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist

WORKDIR /app/backend
ENV PATH="/app/backend/.venv/bin:$PATH"
ENV AEGIS_ENV=LOCAL_DEMO
ENV AEGIS_DEMO_MODE=true
ENV AEGIS_DATABASE_URL=sqlite+pysqlite:///./aegis_local.db

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && python -m app.cli_seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
