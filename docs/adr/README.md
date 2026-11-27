# Architecture decisions

Use the [MADR template](adr-template.md). Numbers are repository-wide and are
never reused. Proposed decisions require team ratification before their status
becomes accepted; merging a document alone does not supply that ratification.

| Repository ADR | Decision | Status |
| --- | --- | --- |
| [0001](ADR-0001-monorepo-layout.md) | Monorepo layout | Accepted |
| [0002](ADR-0002-python-tooling.md) | Python tooling | Accepted |
| [0003](ADR-0003-tauri-shell-ci-deferred.md) | Initial shell deferral, with SA-6 follow-up | Accepted |
| [0004](ADR-0004-event-message-schema-v1.md) | Shared event and message contract v1 | Accepted |
| [0005](ADR-0005-ui-framework.md) | UI framework; SA-8 requested ADR-001 | Proposed |
| [0006](ADR-0006-container-host-channel.md) | Container-to-host channel; SA-8 requested ADR-002 | Proposed |
| [0007](ADR-0007-interception-architecture.md) | Interception architecture; SA-8 requested ADR-003 | Proposed |
| [0008](ADR-0008-runtime-sentinel-language.md) | Runtime and sentinel language; SA-8 requested ADR-004 | Proposed |
| [0009](ADR-0009-model-gateway-boundary.md) | Model format and gateway boundary; SA-8 requested ADR-005 | Proposed |
| [0010](ADR-0010-session-egress.md) | Managed session isolation and egress proxy (SA-31 task ADR-006) | Proposed |
| [0011](ADR-0011-claude-desktop-mcp.md) | Claude Desktop as the agent, our app as the MCP server (SA-56 task ADR-007) | Proposed |

The SA-8 story's five ordinal labels map to 0005–0009 because 0001–0004
already exist. See the [spike review and go/no-go record](../spikes/spike-review-sa8.md).
