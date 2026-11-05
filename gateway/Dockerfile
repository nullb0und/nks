# Build only the gateway and its locked production dependencies.
FROM python:3.12-slim-bookworm AS builder
COPY --from=ghcr.io/astral-sh/uv:0.9.5 /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv
COPY pyproject.toml uv.lock ./
COPY gateway ./gateway
COPY supervisor/pyproject.toml supervisor/pyproject.toml
COPY tests/e2e/pyproject.toml tests/e2e/pyproject.toml
RUN uv sync --frozen --no-dev --package gateway --no-editable

FROM python:3.12-slim-bookworm AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH" SAW_GATEWAY_PORT=8000
# Apply available Debian security fixes even when the upstream image tag is cached.
# Disable download retries while upgrading the APT version affected by CVE-2026-109518.
RUN apt-get -o Acquire::Retries=0 update \
    && apt-get -o Acquire::Retries=0 upgrade --no-install-recommends -y \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gateway \
    && useradd --uid 10001 --gid gateway --no-create-home gateway
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY gateway/alembic.ini /app/gateway/alembic.ini
COPY gateway/migrations /app/gateway/migrations
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('SAW_GATEWAY_PORT','8000')+'/healthz',timeout=3)"
CMD ["saw-gateway"]
