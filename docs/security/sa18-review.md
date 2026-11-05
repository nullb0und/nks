# SA-18 independent AI security review — 2026-11-04

An agent separate from the implementation author reviewed gateway auth and then
rechecked the corrections. This is an independent AI review, not human developer
signoff. Hosted-provider checks and actual deployment evidence are tracked separately.

| Priority | Finding | Correction and regression evidence |
| --- | --- | --- |
| P1 | Duplicate signup could activate an attacker's pre-registered password | Each verification action stores its registration's pending hash; confirmation atomically promotes that hash and clears it. Tests cover both prior attacker registration and an intervening attacker signup. |
| P1, deployment-dependent | Mounted/root-path deployments skipped `/v1` authentication | The guard now uses Starlette's route-path semantics; a parent app mounting the gateway under `/gateway` rejects unauthenticated protected requests. |
| P2 | Invalid reset confirmations consumed Argon2 slots without limits | Cheap code/account/expiry preflight occurs before hashing; confirmation then locks and revalidates. IP/code limits also apply. Invalid codes never invoke hashing. |
| P2 | Rejected IPs could create unlimited account-rate buckets | Rate limiting takes locks in IP-then-account order and rejects an exhausted IP before allocating another account/code bucket. |

The reviewer independently ran five targeted regression tests and an adversarial
reset race: invalidating the code during password hashing caused rejection and
left the original password valid. A consumed/stale verification code could not
replace an activated password. Rate-state and mounted-route proofs also passed.
No concrete JWT-signature, algorithm-confusion or refresh-family transaction
bypass was found in the reviewed implementation.

The reviewer also checked the HTTPS mail adapter: Basic authentication, public
TLS certificate verification, disabled redirects/proxies, bounded requests and
production rejection all passed targeted tests. The test mailbox image refuses
startup when its authentication configuration is missing (verified exit code 1).
Shared public-origin validation covers both email providers. Final independent
file re-review found no unresolved blocking finding in these changes.

Independent staging probes verified plaintext rejection, authentication
requirements after STARTTLS, acceptance of valid credentials over verified TLS,
and rejection of a mismatching certificate hostname. nginx overwrites forwarded
headers and the gateway trusts only the proxy's fixed internal address. Public
ports in the local profile bind to loopback; gateway and Postgres stay unpublished.

The previously uncommitted `0002_auth` migration now includes the pending hash
column. No deployed SA-18 schema existed when it was edited. Deployments that
already applied an earlier version require a new additive migration instead of
editing their migration history.

Remaining boundaries: human security approval, provider-specific external
deliverability, hosted-ingress verification and operational retention/spending
limits must be assessed in the applicable deployment. Mailpit is a test inbox.
