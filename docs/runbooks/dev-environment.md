# Runbook: developer environment

One-time setup for working on the Sandboxed Agent Workbench monorepo.

## Prerequisites

| Tool | Version | Notes |
| --- | --- | --- |
| [just](https://github.com/casey/just) | latest | task runner (`just --version`) |
| [uv](https://docs.astral.sh/uv/) | latest | Python env/lock (`uv --version`) |
| Rust via [rustup](https://rustup.rs) | stable | runtime crates (`cargo --version`) |
| [Node.js](https://nodejs.org) | ≥ 20 | UI (`node --version`) |
| [pnpm](https://pnpm.io) | 12.x | UI packages (`corepack enable pnpm` or `npm i -g pnpm`) |
| Docker | any recent | for `just test-docker` and `just e2e`; setup: [docs/dev-setup.md](../dev-setup.md) (Linux-only tests for now) |
| pre-commit | latest | hooks (`pip install pre-commit`) |

Windows: develop inside Git Bash (recipes run `sh`); Docker Desktop with WSL2 backend.

## Setup

```bash
# 1. Python: creates .venv, installs all workspace members + dev tools from uv.lock
uv sync

# 2. UI: installs node_modules from pnpm-lock.yaml
pnpm --dir ui install

# 3. Rust: first build generates runtime/Cargo.lock — commit it
cargo build --manifest-path runtime/Cargo.toml

# 4. Pre-commit hooks (ruff, cargo fmt, prettier, gitleaks, conventional commits)
pre-commit install
pre-commit install --hook-type commit-msg
```

## Verify

```bash
just lint   # ruff + mypy, cargo fmt --check + clippy, eslint + prettier, schemas
just test   # pytest, cargo test, vitest (Docker-dependent e2e excluded)
just build  # cargo build, tsc + vite build
```

## Day-to-day

| Command | Does |
| --- | --- |
| `just lint` | everything the CI lint job checks |
| `just fmt` | auto-format Python (ruff), Rust (cargo fmt), UI (prettier) |
| `just test` | unit tests for all areas |
| `just build` | Rust runtime + UI frontend |
| `just e2e` | Docker-dependent e2e tests (`pytest -m docker`) |
| `just test-docker` | Docker harness smoke tests (builds the test images first) |
| `just py-test` / `just rust-test` / `just ui-test` | one area only |

## Troubleshooting

- **`uv run ...` picks up odd packages** — recreate the venv: `rm -rf .venv && uv sync`.
- **pre-commit hook fails with "cargo: command not found"** — the Rust toolchain is
  not on PATH in that shell.
- **`pnpm install --frozen-lockfile` mismatch** — your pnpm major differs from the
  one that generated `ui/pnpm-lock.yaml`; use pnpm 12.x.
- **Windows line-ending churn** — none expected: `.gitattributes` forces LF in the
  repo and on checkout (overriding `core.autocrlf`), `.editorconfig` and
  `runtime/rustfmt.toml` pin the same convention for editors and rustfmt.
