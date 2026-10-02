# ADR-0002: Python tooling — uv workspace, ruff, mypy, pytest

- **Status:** accepted (SA-1)
- **Date:** 2026-10-02
- **Deciders:** nullb0und, kristoferUA, SaloEdusBEER

## Context

Two Python services (`supervisor/`, `gateway/`) plus a Docker-dependent e2e
suite (`tests/e2e/`). The story mandates uv (or Poetry), ruff, mypy, pytest.

## Decision

- **uv workspace** rooted at the repo root: `supervisor`, `gateway` and
  `tests/e2e` are workspace members; the root is a virtual (non-package)
  project. One `uv.lock` at the root pins every Python dependency.
- **Lint config lives at the root** (`[tool.ruff]`, `[tool.mypy]`,
  `[tool.pytest.ini_options]` in the root `pyproject.toml`) so one command
  covers all Python code; member pyprojects stay minimal packaging manifests.
- **ruff is pinned exactly** (`ruff==0.16.10`) to match the pre-commit hook rev;
  bump both together (`pre-commit autoupdate`).
- **pytest** default excludes the `docker` marker (`addopts = "-m 'not docker'"`);
  the Linux-only e2e CI job runs `pytest tests/e2e -m docker` explicitly.

## Consequences

- One sync, one venv, one cache for all Python in CI (`uv sync --locked`).
- Single-config linting avoids drift between services; a service needing
  private config later can override locally (ruff/mypy support per-dir config).
- The e2e suite runs in CI on Linux only; the `docker` marker keeps it out of
  every other run.
