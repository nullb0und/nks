# Gateway accounts and authentication (SA-18)

The desktop supervisor forwards a user's gateway bearer credential. Provider
credentials stay at the gateway. SA-18 extends the SA-17 FastAPI/SQLAlchemy
boundary; it does not change the local supervisor session token or implement
model adapters. `/v1/chat` now requires user authentication before its existing
501 response. Health, readiness, version, docs and the separately authenticated
metrics endpoint remain operational endpoints.

`auth/routes.py` owns bounded HTTP inputs, `auth/service.py` owns transactions,
`auth/crypto.py` owns credentials, and `auth/mail.py` adapts STARTTLS SMTP. The
app-wide `enforce_v1_auth` dependency invokes `require_user` for every registered
`/v1` route except an exact allowlist of auth paths. `require_user` returns frozen
`UserInfo`, validates the JWT and checks account and session state in Postgres.
Adding a versioned route through `app` also inherits the authentication check.

## Credentials and concurrency

Passwords contain 12–128 characters and must score at least 3 in zxcvbn. Only
the first 72 characters enter zxcvbn, its supported input limit; the full password
is always hashed and verified. Argon2id uses 64 MiB, 3 passes, 4 lanes, a random
16-byte salt and a 32-byte result. These are the RFC 9106 low-memory parameters;
at most two Argon2 operations execute concurrently per process (128 MiB).
Benchmark on each deployment's actual CPU/memory before changing them. Existing
hashes are upgraded at successful login. Unknown, locked, disabled and unverified
accounts all execute one password verification and receive the same 401.

Access JWTs last 900 seconds. Only Ed25519/EdDSA is accepted; `kid` selects from
a configured in-memory key ring, never from a URL/file supplied by a token.
Issuer, audience, expiry, not-before, issue time, subject, session family, account
version and token purpose are required. Unknown keys, alternate algorithms and
overlong lifetimes fail closed. Responses use `Cache-Control: no-store`.

Refresh credentials contain 256 random bits. Only SHA-256 digests are persisted.
A login creates a new family; rotation consumes the old token and links it to its
replacement. The family's absolute lifetime is 30 days from login, so rotation
does not extend it indefinitely. Every mutation for an existing account obtains
the same Postgres user row lock before reading/mutating credentials. Consequently,
concurrent refreshes serialize: the first rotates, the next observes consumption,
revokes all live tokens in that family, commits the audit event, and returns 401.
The other device families remain active. This commit happens before raising the
authentication error, so revocation cannot be rolled back by error handling.

Logout revokes the supplied token's whole family and is idempotent for a known
token. Every authenticated request checks for a live family member, making logout
and compromise revocation immediately effective for access JWTs too. Password
reset increments the account version and revokes every family. Disabled or
unverified accounts cannot authenticate or refresh.

Verification codes expire after 24 hours and reset codes after 30 minutes. Both
are one-time, purpose-bound, random 256-bit values stored only as hashes. A new
request invalidates older codes of the same purpose. Reset requires a previously
verified account. The reset confirmation changes the password, clears temporary
lockout, consumes all outstanding action codes and invalidates every session.
No endpoint returns an email code in its response.

Each verification code carries the pending password hash from that exact signup.
Email confirmation promotes only that hash while holding the user lock; stale
codes cannot activate an earlier registrant's password or modify a verified user.
Pending hashes are cleared on consumption/invalidation. Reset confirmation checks
code eligibility before hashing and revalidates it under the user lock afterward.

## Abuse protection and data

Postgres rate buckets use atomic insertion and row locks. The defaults allow
30 requests per IP and 10 per account, per operation, in a 300-second window for
register, login and reset request. Both dimensions are consumed, including denied
attempts while the IP remains within its limit. An exhausted IP is rejected before
allocating an account/token bucket, bounding state growth from that address.
Reset confirmation also has IP/code limits. Counters are shared across workers and survive restarts. Bucket keys
are HMAC-SHA256 of operation/dimension/value using `AUTH_PEPPER`; no raw IP or
email is retained in these counters. Only Uvicorn interprets proxy headers, using
the existing explicit trusted-ingress configuration. Five login failures cause
a 15-minute account lockout; successful login or password reset clears failures.

Registration and reset requests return the same 202 message for existing and
absent accounts. Login always returns the same error for rejected credentials or
account states. Invalid invites use one generic error independent of account
existence; invite digests use a constant-time comparison. Email is validated and
canonicalized to lowercase under the product's case-insensitive mailbox policy.
SQLAlchemy binds all user inputs as parameters.

Email sends run after the HTTP response through bounded STARTTLS SMTP with
certificate verification. Codes appear in email text, never in links, headers,
query parameters or telemetry. SMTP delivery failures produce only the generic
`EmailDeliveryError` event. This delivery mechanism is best effort: process loss
after commit can lose a message. The user can repeat registration/reset to obtain
a new code, subject to rate limits. A durable mail queue is future work if
guaranteed retries are required.

`auth_audit` contains only event, timestamp, pseudonymous user/family IDs and an
event ID. It records `login`, `login_failed` and `refresh_reuse_detected`; it
contains no email, IP, device name, token or password. The existing telemetry
allowlist and no-body logging policy also cover all auth routes.

Operational retention: delete rate buckets older than 24 hours and expired action
tokens after 48 hours. Retain consumed refresh tokens until the entire family's
absolute expiry so reuse detection remains possible; delete expired families in
one transaction (respect the `replaced_by` self-reference). Apply the deployment's
approved audit retention policy; 30 days is the suggested beta default. No
automatic background cleanup is scheduled by this change.

## Verification and outstanding acceptance

`gateway/tests/test_auth.py` runs flows on SQLite for fast local checks and on
the actual Alembic schema in a disposable Postgres `*_test` database in Gateway
CI. Postgres additionally exercises concurrent refresh reuse. The suite covers
verification/login/logout, reset and revocation, expiration, rate limits in both
dimensions, temporary lockout, key rotation, algorithm confusion, weak passwords,
SQL injection inputs, dummy password verification, constant-time invites and
credential-free logs. SQLite results alone do not validate Postgres locking.

Before accepting the story, complete the real-mailbox staging reset flow in
[the staging runbook](../runbooks/gateway-auth.md) and have a second developer
review the auth boundary, concurrency transactions, secrets and deployment
configuration. Automated tests and self-review do not replace that review.

An [independent AI security review](../security/sa18-review.md) identified and
rechecked four corrected findings. The reproducible local staging profile verifies
actual STARTTLS delivery and mailbox-driven reset. Hosted free staging may use
the HTTPS Mailpit adapter because Render free blocks standard outbound SMTP ports;
this provider is restricted to test/staging and cannot be selected in production.

References: [Argon2 parameters](https://argon2-cffi.readthedocs.io/en/stable/parameters.html),
[PyJWT verification API](https://pyjwt.readthedocs.io/en/stable/api.html),
[SQLAlchemy row locks](https://docs.sqlalchemy.org/en/20/orm/session_api.html#sqlalchemy.orm.Session.get).
