# Runbook: repository administration

One-time + occasional GitHub settings for the Sandboxed Agent Workbench repo.
These live in GitHub settings (not in git), so they are applied by hand by a
repo admin.

## Protect `main` (SA-1 acceptance)

GitHub → repo → **Settings → Branches** (or Rules → Rulesets on newer UI):

- **Require a pull request before merging**
  - Required approvals: **1**
  - Dismiss stale pull request approvals when new commits are pushed: on
  - Require review from Code Owners: on (needs a valid `CODEOWNERS`, see below)
- **Require status checks to pass before merging**, required checks:
  - `lint (ubuntu-latest)` and `lint (windows-latest)`
  - `test (ubuntu-latest)` and `test (windows-latest)`
  - `build (ubuntu-latest)` and `build (windows-latest)`
  - `e2e (linux, Docker)`
  - Require branches to be up to date before merging: on
- **Do not allow force pushes** / **Do not allow deletions**
- Recommended: **Require linear history** (no merge commits with our
  conventional-commit + squash-merge flow)

## CODEOWNERS

`.github/CODEOWNERS` ships with a placeholder owner (`@dev-a`). Once the GitHub
organization and teams exist:

1. Replace `@dev-a` with the real team (e.g. `@<org>/saw-core`).
2. Uncomment the per-area rules as teams form.
3. Verify GitHub shows no errors: the CODEOWNERS page in Settings highlights
   invalid rules.

## Conventional commits

- Rules: `CONTRIBUTING.md`.
- Enforced locally by the `conventional-pre-commit` commit-msg hook.
- Optional hard enforcement in CI later: add a commit-lint job that checks the
  PR title (needs admin consent for a third-party app, or a tiny script job).

## Releases

- v1 process: tags only (`v0.x.y`), no packaging pipeline yet.
- `spikes/` and release builds: never ship spike code (ADR-0001); if a release
  pipeline exists one day, exclude `spikes/` from its inputs explicitly.

## Secret handling

- gitleaks pre-commit hook scans commits; add `.gitleaksignore` only with a
  comment explaining each allowlisted finding.
- If a secret lands despite that: rotate the secret first, then rewrite
  history with an admin, in that order.
