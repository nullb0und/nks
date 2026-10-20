# ADR-0009: Normalize model messages and keep provider credentials in the gateway

- **Status:** success
- **Date:** 2026-10-20
- **Deciders:** nks

## Context

SA-8 requested ADR-005. [SA-5](../../spikes/spike-c-loop/README.md) records a
real Gemini tool-call round trip and passing container key-absence checks
(inspect, filesystem and process environments). It used a host-environment
provider key deliberately; this proves the container guarantee, not the product
requirement that provider keys exist only in a separate gateway.

[ADR-0004](ADR-0004-event-message-schema-v1.md) and the
[current schema](../../schemas/model-request.schema.json) already normalize
text roles, content and tool calls. The strict shared envelope lacks a model
response type, streaming replies and opaque provider continuation state. SA-5
needed the original Gemini parts, including `thoughtSignature`, to be replayed
without reconstruction; losing these caused a real HTTP 400. Its local reply
format is not a production contract.

## Decision

We will keep the schema-owned, versioned normalized request as the common
agent/supervisor/gateway boundary. Provider adapters in the gateway translate
requests and responses, validate generation options and reject credentials,
arbitrary endpoints and auth/routing overrides from container-controlled input.
The host supervisor authenticates to the gateway using a user/session
credential; only the gateway retrieves provider keys and calls providers.
Do not pass provider keys through the host, container, channel, logs or audits.

We will use the existing authenticated WebSocket channel for container
`model.request` traffic. The gateway may use HTTP/streaming upstream; the agent
does not gain arbitrary direct HTTP access. Reconcile the root design's HTTP
versus WebSocket wording during SA-24 rather than adding a second container
entry point without a contract.

Before production consumers ship, schema owners must add correlated model
responses, tool results, error/cancellation and stream lifecycle semantics
through the versioning process in ADR-0004, with shared examples and consumer
rejection tests. A policy `{id, allow}` verdict must never stand in for a model
reply. Do not send new fields through the strict v1 schema without that change.

We will retain exact provider continuation parts in a bounded gateway-side
session store and return an opaque, session-bound continuation handle to the
agent. Normalized tool calls/results remain visible in the shared contract.
The gateway resolves the handle and replays the original provider parts
unchanged, never trusting agent-reconstructed signatures. Define expiry,
cross-session rejection, replay/retry and retention rules in SA-19/24. This
handle design is proposed production work; the spike instead carried raw parts
through the guest, so it does not validate the store yet.

## Consequences

SA-12, SA-19, SA-24 and SA-38 need translation fixtures, tool-call correlation,
opaque-state handling and streamed errors. SA-17/46 need gateway-only secrets
and redaction; SA-24 must repeat K1–K3 plus host key-absence checks against the
real gateway. A failed credential-absence check blocks release and requires
proxy redesign, regardless of a successful model response.

No schema changes are made by this ADR. Existing text-only v1 consumers and
examples remain valid; the missing response/continuation contract is an
explicit Sprint 2 prerequisite in the [backlog](../planning/sa8-backlog.md).
