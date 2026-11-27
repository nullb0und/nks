# ADR-0011: Claude Desktop as the agent, our app as the MCP server

- **Status:** proposed
- **Date:** 2026-11-27
- **Deciders:** SA-56 contract reviewers (Dev A, Dev B, Dev C)

## Context

SA-56 calls this decision ADR-007 in the sprint plan. Repository ADR-0007
covers interception architecture, so this decision uses the next repository
number. [ADR index](README.md)

The model loop described in ADR-0009 uses SAW's hosted gateway and a provider
credential. The Sprint 5 beta needs a path that incurs no Claude API charges
for this project. Users can run Claude Desktop under their own Claude accounts
and install a local desktop extension. Their usage follows their Claude plan.
SAW uses Anthropic's supported local MCP extension mechanism and leaves
Claude sign-in and model use to the official client. This avoids handling
Claude account credentials, replaying subscription sessions, or automating
Claude's UI for model access. CI uses a scripted MCP client and needs no
Claude account or model. [Claude Desktop extensions](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)

## Decision

Claude Desktop is the beta's chat and agent. SAW exposes local tools as an
MCP server. Claude Code can use the same stdio protocol as an additional
client. The user installs the desktop extension and starts the sandbox
session in SAW.

```text
Claude Desktop / Claude Code (user's own Claude account)
        │ MCP over stdio (the client starts our bridge process)
        ▼
  sa-mcp bridge ── localhost, MCP-scoped token ──▶ Supervisor (SAW)
                                                    │ policy, audit, live feed
                                                    │ file broker, egress proxy
                                                    ▼
                                             Hardened container
                                             runtime = executor only
```

- The bridge authenticates to the supervisor with a short-lived scope tied
  to the running app. The supervisor binds tool calls to the active session.
  Session lifecycle, project, image, policy, overrides, and rule inspection
  remain under app control.
- Reuse the parser, policy engine, file broker, container isolation, egress
  proxy, audit log, and live feed. The supervisor authorizes each action
  before dispatch and records the decision. The runtime executes approved
  work over the existing authenticated channel.
- The contract lives in [mcp-tools.json](../../schemas/mcp-tools.json). The
  bridge advertises its tool entries via `tools/list`, passes its
  `instructions` in the initialize response, and uses its fixed MCP error
  results. Generated argument and result types and offline tests consume this
  same file. [MCP tools and results](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- SAW controls actions the client routes through SAW tools. Other local
  extensions and built-in client tools have their own access. The setup
  wizard documents that boundary.
- The report tool reads a redacted stopped-session summary only after the
  user creates a single-use code in the app. The report omits file contents,
  secrets, and internal rule data. SA-64 implements code creation, expiry,
  consumption, and export.

## Paused work and rollback

- Pause the hosted model gateway, account UI, model proxy, and SAW chat UI
  for the beta. Keep the existing gateway agent path behind the opt-in
  `gateway-agent` runtime feature in SA-59 and the matching desktop mode
  in SA-62. Pause the OpenAI and Gemini adapters from the old SA-38 plan.
- Move the sentinel and syscall layer (SA-35/36), host-tool broker (SA-32),
  presets and benchmark (SA-33), pause and override (SA-34), and rule editor
  (SA-37) to Sprint 6. The beta relies on the tool-level checks, the hardened
  container, the file broker, and the egress proxy.
- To return to ADR-0009, rebuild with `gateway-agent` enabled, select the
  gateway mode in the desktop, point it at a configured HTTPS gateway, and
  sign in. Exercise the existing model stream and cancellation checks before
  shipping it. The mode switches are part of SA-59 and SA-62.

## Consequences

The beta can run with local components and the user's Claude client. SA-57
implements the bridge and session binding, SA-58 implements the handlers,
and SA-59 implements executor mode. SA-63 handles extension setup and SA-66
covers scripted end-to-end tests. Manual Claude Desktop verification and
client compatibility are release checks.

ADR-0009 remains the design for the opt-in gateway mode. This story records
the beta architecture and freezes the tool contract for team review.
