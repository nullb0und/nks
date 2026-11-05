# Gateway auth deployment and acceptance (SA-18)

Apply Alembic through `0002_auth` before serving this version. The change is
additive relative to SA-17. An old gateway image's strict readiness revision
check will reject the new schema; coordinate rollback of that check or restore
the prior revision only on a disposable environment. Downgrading `0002_auth`
deletes all accounts, credentials and authentication audit records.

## Secret configuration

Inject secrets through the deployment secrets manager/environment or Pydantic
`_secrets_dir`. Never commit them, print them in CI, or use Docker build args.
Staging/production refuse application startup without signing/abuse secrets and
an email provider. Development can expose operational endpoints without auth
configuration, but user authentication then fails closed with 503.

| `SAW_GATEWAY_` variable | Value |
| --- | --- |
| `AUTH_SIGNING_KEY` | Ed25519 private key as multiline PKCS8 PEM from the secret store |
| `AUTH_SIGNING_KID` | Nonempty identifier, e.g. `sa18-1`; never reuse an ID for another key |
| `AUTH_VERIFICATION_KEYS` | Optional JSON object mapping retained key IDs to public PEM strings |
| `AUTH_PEPPER` | Independent random secret of at least 32 characters for hashed rate keys |
| `AUTH_ISSUER` / `AUTH_AUDIENCE` | Default `saw-gateway` / `saw-gateway-v1`; keep stable across replicas |
| `AUTH_PUBLIC_URL` | Public gateway origin; HTTPS is required on staging/production |
| `SMTP_HOST` / `SMTP_PORT` | STARTTLS SMTP endpoint, default port 587 |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | Provider credentials; both set or both absent |
| `SMTP_FROM` | Provider-verified sender address |
| `MAIL_PROVIDER` | Default `smtp`; `mailpit` is available only in test/staging |
| `MAILPIT_URL` | HTTPS origin of the secured test inbox when `MAIL_PROVIDER=mailpit` |
| `MAILPIT_USERNAME` / `MAILPIT_PASSWORD` | Test provider API credentials, injected as secrets |
| `REGISTRATION_INVITE_REQUIRED` | Set `true` to close beta registration (Render default) |
| `REGISTRATION_INVITE_CODE` | Shared beta secret, compared by fixed-length digests |
| `AUTH_RATE_WINDOW_SECONDS` | Default 300 |
| `AUTH_IP_LIMIT` / `AUTH_ACCOUNT_LIMIT` | Default 30 / 10 per window per operation |
| `AUTH_LOCKOUT_FAILURES` / `AUTH_LOCKOUT_SECONDS` | Default 5 / 900 |

Generate the Ed25519 key through your secrets manager/key tooling, or use
`openssl genpkey -algorithm ED25519` with output redirected directly into a
restricted secret file outside the checkout. The private key is loaded at startup;
it is never generated automatically by the server. Configure a verified sender,
STARTTLS support and any sender-domain DNS required by the chosen email provider.
No email account, paid resource or deployment is created by this change.

To rotate keys, first deploy the new public key in every replica's
`AUTH_VERIFICATION_KEYS`; then deploy the new private key and new active `kid`
while retaining the previous public key. After all replicas have switched and
15 minutes have elapsed, remove the old public key. Refresh credentials do not
depend on signing keys and can obtain access JWTs under the new key. If a private
key is compromised, remove its public key immediately to reject its JWTs.

## HTTP flows

Use JSON request bodies and `Authorization: Bearer <access_token>` for `/v1/me`,
`/v1/chat` and future protected routes. Do not put any credential in URLs.
The following table documents request fields; secrets are placeholders only.

| POST endpoint | JSON body | Expected success |
| --- | --- | --- |
| `/v1/auth/register` | `email`, `password`, optional `invite_code` | 202, generic email instructions |
| `/v1/auth/verify-email` | `token` from verification email | 204 |
| `/v1/auth/login` | `email`, `password`, optional `device_name` (max 100 characters) | 200 token pair |
| `/v1/auth/refresh` | `refresh_token` | 200 replacement pair; discard the previous refresh credential |
| `/v1/auth/logout` | `refresh_token` | 204, revokes that device family |
| `/v1/auth/password-reset/request` | `email` | 202, generic email instructions |
| `/v1/auth/password-reset/confirm` | `token` from reset email, new `password` | 204 |

Token pairs contain `access_token`, `refresh_token`, `token_type: "Bearer"` and
`expires_in: 900`. Store refresh credentials in the desktop's secure credential
store. Serialize refresh requests per device; retrying a consumed credential
triggers family revocation. Passwords require 12–128 characters and zxcvbn score
3 or 4. 401 failures are generic, 422 rejects input/password strength, and 429
includes `Retry-After`. No auth endpoint sets cookies or accepts query credentials.

## Staging acceptance evidence

After the reviewed change is deployed with real secrets and a working provider:

1. Confirm `/readyz` and public HTTPS/HSTS. Verify missing, forged and expired
   access credentials cannot call `/v1/me` or `/v1/chat`.
2. Register a controlled mailbox with the beta invite; receive its verification
   email, submit the code, log in and call `/v1/me` successfully.
3. Request a password reset; receive the real provider email and submit its code
   with a new strong password. Confirm the old password, old access JWT and all
   previous refresh credentials fail; confirm new-password login succeeds.
4. Confirm reusing the reset code fails. Request reset for an unknown mailbox and
   verify the response matches that for the known mailbox. Monitor only generic
   delivery-error counts; never copy codes or passwords into acceptance evidence.
5. Rotate a refresh credential once; replay the consumed one. Confirm both the
   replacement refresh credential and that family's access JWT now fail, while
   a separately logged-in device still works. Check the minimal audit event.
6. Exercise the configured account/IP limits and temporary lockout using only
   controlled beta accounts. Confirm trusted-ingress IP handling on the deployment.
7. Record deployment ID, timestamp, mailbox delivery outcome, test outcomes and
   the second developer's security review. Exclude email addresses and secrets.

Local verification:

```sh
uv sync --locked
uv run pytest gateway/tests
# Only a disposable Postgres database whose name ends in _test:
SAW_GATEWAY_TEST_DATABASE_URL=postgresql+psycopg://.../gateway_test \
  uv run pytest gateway/tests -m 'docker or not docker'
uv run ruff check gateway
uv run mypy
```

SMTP delivery uses a background task with a five-second connection timeout.
If delivery fails or the process exits after issuing a code, repeat the request
to issue a replacement. There is no durable outbound mail queue yet. Follow the
retention guidance in [the auth design](../design/gateway-auth.md) and verify mail
delivery again after changing credentials, sender or provider.

## Self-contained staging mail verification

Run this profile when external provider credentials are unavailable:

```sh
uv run python -m infra.scripts.gateway_staging up
uv run python -m infra.scripts.gateway_staging verify
uv run python -m infra.scripts.gateway_staging down
```

It provisions Postgres, the real gateway image with `ENVIRONMENT=staging`, nginx
HTTPS at `https://localhost:58443`, and a private Mailpit inbox at
`https://localhost:58025`. SMTP requires STARTTLS and authentication. The verifier
trusts only the generated CA, checks certificate hostnames and reads verification
and reset codes from delivered mailbox messages. It also verifies old-session
revocation, one-time reset use, generic unknown-account responses and secret-free
gateway/proxy logs. Negative protocol probes reject plaintext, unauthenticated
SMTP and incorrect TLS hostnames. Gateway and Postgres have no published ports.

Generated keys, credentials, certificates and the inbox password live only in
the ignored `.tools/sa18-staging` directory. Linux uses private file modes;
Windows additionally removes inherited directory ACLs and grants the current
user access. The CA is not installed into the OS trust store; its certificates
expire after 30 days. `prepare` preserves credentials for existing data volumes.
`down` retains test volumes. Before generating a fresh profile after expiry,
deliberately remove this disposable profile's volumes and generated secret state.
Do not reuse this profile for production data or publicly publish its ports.

Gateway CI runs this profile and uploads only `verification.json`, which excludes
mailbox addresses, passwords and codes. Mailpit captures mail privately instead
of delivering to external mailboxes. This validates the application's complete
mailbox workflow; external deliverability and sender-domain reputation remain
separate checks.

For free hosted staging, `MAIL_PROVIDER=mailpit` can use authenticated HTTPS
`MAILPIT_URL`, `MAILPIT_USERNAME`, and `MAILPIT_PASSWORD` with `SMTP_FROM` as sender.
The API client verifies public TLS certificates, disables redirects/environment
proxies and uses a bounded timeout. This provider is rejected in production.
Keep the read/send inbox credentials separate where supported by the provider.

The Render Blueprint provisions a protected Mailpit web service alongside
the gateway. Configure database access only in the hosting secret controls;
the repository deliberately declares neither a hosted database nor a binding.
Set `MP_UI_AUTH` to `reviewer:<random-secret>` and inject
the same password as `MAILPIT_PASSWORD`. Set `MAILPIT_URL` to the mailbox service's
public HTTPS origin. Do not use its internal hostname: free web services do not
receive private inbound traffic. This trial captures mail rather than forwarding
it to external recipients. Only the feature branch is used for a pre-merge trial;
no merge to `main` is required or implied by the trial.

When using direct MCP creation for a trial, its explicit service configuration is
the source of truth. Do not subsequently import/sync the Blueprint against those
resources without reconciling names and secrets. Hosted database identifiers,
workspace details, connection strings and bindings stay outside the repository.
No paid plan or overage enrollment is part of this setup.
