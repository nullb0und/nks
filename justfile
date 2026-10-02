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

# ----------------------------------------------------------------- Rust ---

# Lint the Rust runtime workspace (cargo fmt --check + clippy)
rust-lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Format the Rust runtime workspace
rust-fmt:
    cargo fmt --all

# Test the Rust runtime workspace
rust-test:
    cargo test --workspace

# Build the Rust runtime workspace
rust-build:
    cargo build --workspace

# ------------------------------------------------------------------ UI ---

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

# Build the UI (tsc + vite)
[working-directory: 'ui']
ui-build:
    pnpm install --frozen-lockfile
    pnpm build

# -------------------------------------------------------------- Schemas ---

# Validate the shared JSON Schemas
schema-check:
    uv run python infra/scripts/validate_schemas.py

# ------------------------------------------------------ Aggregate targets ---

# Lint everything (Python, Rust, UI, schemas)
lint: py-lint rust-lint ui-lint schema-check

# Format everything
fmt: py-fmt rust-fmt ui-fmt

# Test everything except Docker-dependent e2e tests
test: py-test rust-test ui-test

# Build everything (Rust runtime + UI frontend)
build: rust-build ui-build

# Run the Docker-dependent e2e tests (Linux only for now; requires Docker)
e2e:
    uv run pytest tests/e2e -m docker
