# Sandboxed Agent Workbench — root task runner.
#
# Prerequisites: just, uv, Rust toolchain (rustup), Node 20+, pnpm, Docker (e2e only).
# See README.md → "Development" and docs/runbooks/dev-environment.md.

default:
    @just --list

# ---------------------------------------------------------------- Python ---

# Lint and type-check the Python code (ruff + mypy)
py-lint:
    uv run ruff check .
    uv run ruff format --check .
    uv run mypy

# Auto-format and auto-fix the Python code
py-fmt:
    uv run ruff format .
    uv run ruff check --fix .

# Run the unit tests (Docker-dependent e2e tests are excluded)
py-test:
    uv run pytest

# Check policy safety coverage and run the explicit SA-13 latency benchmark
policy-check:
    uv run pytest supervisor/tests/test_policy.py supervisor/tests/test_policy_cli.py supervisor/tests/test_policy_files.py supervisor/tests/test_policy_locations_holder.py supervisor/tests/test_policy_reload.py supervisor/tests/test_policy_reload_app.py supervisor/tests/test_policy_session_selection.py supervisor/tests/test_command_normalizer.py --cov=supervisor.policy --cov-branch --cov-fail-under=90
    uv run python infra/scripts/benchmark_policy.py

# ----------------------------------------------------------------- Rust ---

# Lint the Rust runtime workspace (cargo fmt --check + clippy)
[working-directory: 'runtime']
rust-lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Format the Rust runtime workspace
[working-directory: 'runtime']
rust-fmt:
    cargo fmt --all

# Test the Rust runtime workspace
[working-directory: 'runtime']
rust-test:
    cargo test --workspace

# Build the Rust runtime workspace
[working-directory: 'runtime']
rust-build:
    cargo build --workspace

# ------------------------------------------------------------------ UI ---

# Run the model gateway locally (Postgres URL comes from your environment)
gateway-dev:
    uv run saw-gateway

# Apply gateway migrations using the configured environment/secret-store URL
gateway-migrate:
    uv run alembic -c gateway/alembic.ini upgrade head

# Restore a known Render deployment; RENDER_SERVICE_ID/API_KEY come from your secret store
gateway-rollback deploy_id:
    uv run --package gateway python -m gateway.ops rollback {{deploy_id}}

# Lint the UI (eslint + prettier --check)
[working-directory: 'ui']
ui-lint:
    pnpm install --frozen-lockfile
    pnpm lint
    pnpm format:check

# Format the UI
[working-directory: 'ui']
ui-fmt:
    pnpm format

# Test the UI (vitest)
[working-directory: 'ui']
ui-test:
    pnpm install --frozen-lockfile
    pnpm test

# Build the production Python supervisor sidecar for this native target
sidecar-build:
    uv run --project . --python 3.12 --with pyinstaller==6.22.3 python infra/dev/build_supervisor_sidecar.py

# Run Tauri in dev mode (build the sidecar first with `just sidecar-build`)
[working-directory: 'ui']
ui-dev:
    pnpm tauri dev

# Build the UI (tsc + vite)
[working-directory: 'ui']
ui-build:
    pnpm install --frozen-lockfile
    pnpm build

# -------------------------------------------------------------- Schemas ---

# Validate the shared JSON Schemas
schema-check:
    uv run python infra/scripts/validate_schemas.py

# --------------------------------------------------------------- Docker ---

# Build the Docker test images (sa-test-ubuntu, sa-test-alpine)
images-build:
    bash infra/dev/build-images.sh

# Build selectable catalog images (requires Docker)
catalog-build:
    bash infra/dev/build-catalog.sh

# Run the Docker harness smoke tests (starts and removes containers)
test-docker: images-build
    uv run pytest tests/harness -m docker

# ------------------------------------------------------ Aggregate targets ---

# Lint everything (Python, Rust, UI, schemas)
lint: py-lint rust-lint ui-lint schema-check

# Format everything
fmt: py-fmt rust-fmt ui-fmt

# Test everything except Docker-dependent e2e tests
test: py-test rust-test ui-test

# Build everything (Rust runtime + UI frontend)
build: rust-build ui-build

# Run all Docker-dependent tests (harness + e2e; requires Docker, Linux or WSL2)
e2e: images-build catalog-build
    uv run pytest tests/harness tests/e2e -m docker
