# Gateway development and staging (SA-17)

SA-18 adds required signing/email secrets and protects `/v1/chat`. Follow the
[auth deployment runbook](gateway-auth.md) alongside this operational baseline;
its authentication requirements supersede the SA-17 skeleton notes below.

The gateway is a separate server. Its environment/secret store is the future
home of provider credentials; neither the supervisor nor the container receives
those credentials. Operational routes need no provider key. See the
[SA-19 Claude runbook](gateway-claude.md) for chat configuration, auth and SSE contracts.

## Local development

Install the workspace dependencies with `uv sync --locked`. Supply configuration
through environment variables or Pydantic's `_secrets_dir` when constructing
`Settings`. The service never automatically reads a repository `.env` file.
Keep any shell environment file outside version control and never print it in CI.

For a disposable local Compose stack, set these variables in your shell:

- `POSTGRES_PASSWORD`: a newly generated development password.
- `SAW_GATEWAY_DATABASE_URL`: `postgresql+psycopg://gateway:<url-encoded-password>@postgres:5432/gateway`.
- `SAW_GATEWAY_METRICS_TOKEN`: a random secret of at least 32 characters.

Then run `docker compose -f gateway/compose.yaml up --build`. Postgres binds only
to host loopback, migrations finish before the application starts, and the app is
available at `http://127.0.0.1:8000`. The Postgres volume persists across restarts;
changing its password environment variable does not rotate an existing DB role.

To run the app outside Compose, use `127.0.0.1` instead of `postgres` in the URL,
run `just gateway-migrate`, then `just gateway-dev`. OpenAPI is published at
`/openapi.json`, with Swagger UI at `/docs`.

## API contract

| Endpoint | Meaning |
| --- | --- |
| `GET /healthz` | Liveness: `200 {"status":"ok"}`; independent of Postgres |
| `GET /readyz` | Checks Postgres connectivity and expected Alembic revision; 503 until ready |
| `GET /version` | Package version and optional build revision, with no configuration/secrets |
| `POST /v1/chat` | Authenticated Claude chat (JSON/SSE); unsupported providers return 501 |
| `GET /metrics` | Prometheus metrics; requires the metrics bearer credential |

The chat request is the payload in `schemas/model-request.schema.json`: provider,
model, messages, optional parameters and stream. Unknown top-level fields and
invalid tool-call correlation fields reject with 422. SA-19 also accepts normalized
content blocks and validates provider generation options. No credential forwarding
is supported. SA-18 owns user/session authentication; until it lands, chat uses a
separate temporary bearer secret. See the Claude runbook for the handover behavior.

Operational/validation errors use `{error:{code,message}}`; provider errors add a
`retryable` flag. Validation errors never echo input.
All responses have a canonical UUID `X-Request-ID`. Invalid incoming IDs are
replaced. Request bodies are capped at **5 MiB**, including chunked requests and
clients lying about Content-Length. CORS is disabled. The request deadline is
40 seconds; the outbound client's default read/write deadline is 30
seconds with 5-second connect/pool limits, no redirects and no environment proxy.

Readiness has a 3-second overall deadline, bounded connection/pool waits and a
Postgres statement timeout. A DB outage or migration mismatch never passes readiness.

## Pass-through telemetry

Logs are JSON with only a fixed event name, request ID, normalized method,
**route template**, response status, duration and exception class. Model-completion
events also include configured alias and input/output token counts. Unknown paths
use the single `unmatched` label. Never log request/response bodies, query strings,
headers, authorization values, SQL parameters, exception messages, stack locals,
provider content or API keys. Uvicorn access logging is disabled; the JSON
formatter drops third-party message/traceback content.

Prometheus records aggregate request counts and duration with bounded
method/route/status labels. Request IDs and raw URLs are never metric labels.
Scrape `/metrics` using the dedicated metrics token stored in the scraper's
secret store; do not put that token in a URL or a committed Prometheus config.

Sentry is enabled only when `SAW_GATEWAY_SENTRY_DSN` is configured. Automatic
framework integrations, request capture, tracing, breadcrumbs and local-variable
capture are disabled. Only a manually built generic error event with request ID
and exception class is submitted; the `before_send` allowlist drops all other
event content. Do not enable Sentry request attachments or default integrations
without repeating the prompt-leak tests.

## Render staging

`render.yaml` is the managed-platform configuration: a Docker web service and
private managed Postgres in Frankfurt. Both resources explicitly use the **free** plan. No paid resource, upgrade or
billing enrollment is authorized. No resources are provisioned merely by adding
this file. Free Postgres expires after 30 days and has no backups; the free web
service can sleep after 15 idle minutes. This is temporary staging, not a
production availability or retention guarantee. Keep workspace spend limits at
zero and do not add a payment method that enables usage overages.

1. Install/connect Render to the approved workspace and grant its GitHub
   connection access only to this repository. Restrict workspace administration,
   secret editing and deployment access to designated maintainers with MFA.
2. After the implementation is reviewed/merged, import the Blueprint from `main`.
   For an explicitly authorized pre-merge staging trial, select the feature branch
   and temporarily change the service's branch to match; restore `main` afterwards.
3. Render injects the private Postgres URL and generates a metrics token. Supply
   the staging Sentry DSN through Render's encrypted environment/secret controls.
   Provider keys remain absent until SA-19. Never add runtime secrets as Docker
   build arguments, CI repository variables, image layers or source files.
4. Keep Postgres's public IP allowlist empty. The service connects over Render's
   private network. The DB and web service must be in the same region/workspace.
5. Render provides the service's HTTPS `onrender.com` hostname. Optionally attach
   an approved custom staging domain and verify its certificate before use.
6. The app rejects non-HTTPS API requests in staging and emits HSTS
   `max-age=31536000; includeSubDomains`. Render's edge redirects external HTTP
   to HTTPS. Internal health probes may use HTTP for `/healthz` and `/readyz`.
   `SAW_GATEWAY_FORWARDED_ALLOW_IPS=*` is valid **only** behind Render's sole
   ingress; use an explicit proxy IP/network on other hosts.
7. Verify public health/readiness/HSTS with
   `uv run --package gateway python -m gateway.ops check-uptime --url https://<staging-host>`.
8. Set repository variable `GATEWAY_STAGING_URL` to that HTTPS origin (not a
   credential). The scheduled staging-uptime workflow then checks health,
   readiness and HSTS every five minutes. It remains explicitly skipped until
   the URL is configured; a skipped check is not staging verification.

Environment reference (prefix `SAW_GATEWAY_`): `ENVIRONMENT`, `DATABASE_URL`,
`DATABASE_TIMEOUT_SECONDS`, `UPSTREAM_TIMEOUT_SECONDS`, `REQUEST_TIMEOUT_SECONDS`,
`METRICS_TOKEN`, `SENTRY_DSN`, `BUILD_REVISION`, `PORT`, `FORWARDED_ALLOW_IPS`, `MIGRATE_ON_START`, `ALEMBIC_CONFIG`.
Staging refuses startup without DB credentials or a strong metrics credential.
The container runs as UID/GID 10001 and contains only gateway runtime dependencies
and migration files, with no repository or provider secrets.

## Delivery and rollback

The Gateway CI workflow runs on PRs, merges to `main`, manual runs and weekly:
unit/privacy tests, a real Postgres container migration/health test, a locked
dependency audit, a Docker build, a runtime image scan, and an actual image
entrypoint/migration/health test. High/critical fixable image findings and any
dependency-audit finding fail the workflow. No staging or provider credentials
are available to these jobs, including fork PRs.

Render's `autoDeployTrigger: checksPass` waits for the linked `main` commit's
checks. It builds the same locked Dockerfile, runs Alembic at startup before binding the HTTP port,
then releases traffic only after `/readyz` passes. Free web instances do not
support a separate pre-deploy command. `SAW_GATEWAY_MIGRATE_ON_START=true`
enables the locked migration sequence on each cold start/deploy; failure prevents
the new process from accepting traffic. A failed migration or health
check must leave the prior deployment serving traffic. Migrations use a Postgres
advisory lock to serialize concurrent deploy attempts.

One-command rollback:

```sh
# RENDER_API_KEY and RENDER_SERVICE_ID come from the operator's secret store.
just gateway-rollback dep-<known-good-deployment-id>
```

The command pauses automatic deployment first, then invokes Render rollback.
It does not reverse DB migrations. Maintain backwards-compatible, expand/contract
migrations so the previous image can run against the current DB. After repairing
the forward release and verifying health, deliberately re-enable `checksPass` in
Render. A rollback API success means accepted, not that the deployment is healthy;
verify health and the active deployment in Render before declaring recovery.

## Provider account and key rotation checklist

Before SA-19, designated owners must open the chosen provider accounts, accept
their terms, enable MFA and set project-level spending limits/billing alerts.
This story does not create accounts, accept billing terms or store provider keys.

When a provider is enabled, create a new least-privilege project key in its
dashboard, store it only in the gateway's Render secret environment, deploy and
verify a redacted smoke request, then revoke the old key. On suspected exposure,
revoke immediately before replacement. Record owner/date/key identifier, never
the key. Rotate the metrics token and DB credential with the same staged process,
updating both the service and authorized consumers and revoking the old value.

## Verification and acceptance evidence

```sh
uv run pytest gateway/tests
# Only a disposable database whose name ends in _test is accepted:
SAW_GATEWAY_TEST_DATABASE_URL=postgresql+psycopg://.../gateway_test \
  uv run pytest gateway/tests/test_postgres.py -m docker
uv run ruff check .
uv run mypy
docker build -f gateway/Dockerfile -t saw-gateway:local .
```

Record the actual staging URL, current deployment ID, green public health check,
Sentry test event, metrics scrape and automatic post-merge deployment in the PR.
The configuration and local tests alone do not satisfy those staging acceptance
criteria. The confirmed target workspace, Sentry configuration and the
provider-account checklist require the account owner's action.

The external uptime check allows 75 seconds per response (5 seconds to connect)
so normal free-tier cold starts do not produce false outage alerts.

Free-tier limits: [Render free services](https://render.com/docs/free).

References: [Render auto-deploys](https://render.com/docs/deploys),
[Blueprint specification](https://render.com/docs/blueprint-spec),
[rollback API](https://api-docs.render.com/reference/rollback-deploy).
