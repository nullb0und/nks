# Contributing

## Branching model

- `main` is protected: all changes land via pull request, one approval required, CI must pass, no force-pushes. See `docs/runbooks/repo-admin.md` for the exact settings.
- Branch names: `<type>/<short-slug>`, e.g. `feat/policy-engine`, `fix/e2e-docker-skip`.

## Conventional Commits

Commit messages and PR titles follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>): <imperative summary>
```

| Type | Use for |
| --- | --- |
| `feat` | new user-visible functionality |
| `fix` | bug fixes |
| `docs` | documentation only |
| `refactor` | code changes that neither fix bugs nor add features |
| `test` | adding or updating tests |
| `build` | build system or dependency changes |
| `ci` | CI / workflow changes |
| `chore` | maintenance and tooling |
| `revert` | reverts |

Scopes: `ui`, `supervisor`, `runtime`, `gateway`, `schemas`, `infra`, `docs`, `ci`.

Breaking changes: `feat!:` or a `BREAKING CHANGE:` footer.

Enforced locally by the `conventional-pre-commit` commit-msg hook (see `.pre-commit-config.yaml`).

## Pull requests

Use the PR template (`.github/PULL_REQUEST_TEMPLATE.md`) and keep the Definition of Done
checklist honest: tests, docs, schema changes noted, CI green on both runners.

## Local checks before pushing

```
just lint
just test
```

Pre-commit hooks (ruff, cargo fmt, prettier, gitleaks, conventional commits) catch most
issues earlier — install them once:

```
pip install pre-commit
pre-commit install
pre-commit install --hook-type commit-msg
```

## Spikes

Throwaway experiments live in `spikes/` — never imported by shipped code, never linted,
tested or built in CI. Conclusions go into `docs/` as an ADR or design note.
