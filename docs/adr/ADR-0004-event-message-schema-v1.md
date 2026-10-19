# ADR-0004: Shared event and message contract v1

- Status: Accepted
- Date: 2026-10-16
- Scope: SA-7 — Event and message schema v1

## Context

The UI, Python supervisor/gateway and Rust runtime need one interoperable
contract before their transports and policy paths are implemented. Initial
schemas constrained the envelope but allowed arbitrary payload objects, and
the checker only tested JSON syntax and the presence of two metadata fields.
That did not catch mismatched payloads, invalid schema keywords or broken refs.

## Decision

Keep draft 2020-12 JSON Schemas in `schemas/` as the language-neutral source of
truth. Add individual payload schemas for execution, host execution, file
request/submission, network connection, model request and heartbeat. Messages
dispatch to these schemas by `type`; audit records reuse the request payloads
by `event_type`. Objects reject unknown fields, except explicitly open model
generation parameters that require gateway-specific validation.

Use versioned `/v1/` schema IDs and required `schema_version: 1` on envelopes
and audit records. The bare verdict remains exactly `{id, allow}`. Its ID
correlates with the request; envelope IDs identify individual messages. Audit
records have their own ID and an explicit request ID. Rules and overrides are
the only decision sources in v1; judge output is explicitly null.

Audit hashes use lowercase SHA-256 hexadecimal strings, zeroes for the genesis
predecessor, and JCS canonicalization of the record with only `hash` omitted.
The hash input prefixes the decoded predecessor digest; the detailed formula
and protocol semantics are in the [contract reference](../../schemas/README.md).
Schemas validate structure; authentication, authorization, chain verification,
redaction and cross-message state are responsibilities of their owning service.

Register all schema resources locally; never retrieve placeholder IDs over
the network. Check metaschemas, every reference and portable message examples
in CI, and exercise rejection boundaries in the normal Python test suite.
Future consumers must use the same resources and examples, not handwritten
independent schema copies.

## Consequences

Payload contracts and their audit representation evolve together. Consumers
must enable format assertions and enforce peer/message direction separately.
Strict object validation makes new fields/types a versioned contract change.
The initial draft has no production consumers or stored sessions, so there is
no migration. Typed native bindings, transport implementations, binary files,
multimodal model inputs and v2 judge payloads are separate stories.
