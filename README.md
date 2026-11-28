# Sandboxed Agent Workbench: Architecture & Design (v1 draft)

Sprint 1 decision review: [SA-8 evidence and go/no-go proposal](docs/spikes/spike-review-sa8.md),
[architecture decisions](docs/adr/README.md), and
[Sprint 2–7 backlog revision](docs/planning/sa8-backlog.md).
The SA-8 decisions and estimates await team ratification.

## 1. Summary

A desktop app (Windows + Linux) in which an AI agent works inside a hardened Docker container. Every action the agent takes (process, file, network, host tool) is approved or declined by a supervisor outside the container. Version 1 decides with static rules (default deny). Version 2 adds a small local AI judge trained from scratch. All actions are logged to a tamper-evident log and analyzed after the session.

**Fixed decisions**

| Area | Decision |
| --- | --- |
| UI | Tauri or Electron desktop app (recommend Tauri, see 12) |
| Backend | Python supervisor on the host |
| Sessions | One at a time, no sub-agents |
| Isolation | Hardened Docker + seccomp + in-container sentinel |
| Models | Gateway you run, holding your keys for ChatGPT / Gemini / Claude |
| Decisions | Rules first, then AI judge (v2), no human required, manual override allowed |
| Uncertain / error / timeout | Decline |
| Refusal | Bare refusal, no reason to the agent |
| Persistence | Container state saved by default, fresh optional |
| Delivery | v1 rules only, v2 AI judge |

## 1a. Repository layout

| Path | Contents |
| --- | --- |
| `ui/` | Tauri app frontend (React + TypeScript, Vite, pnpm) |
| `supervisor/` | Python host-side supervisor service |
| `runtime/` | Rust cargo workspace: agent runtime, sentinel, launcher |
| `gateway/` | Python model gateway service |
| `schemas/` | JSON Schemas — the [shared wire/policy contract v1](schemas/README.md) |
| `spikes/` | Throwaway spike code — excluded from CI and release builds |
| `tests/e2e/` | End-to-end tests (Docker-dependent, Linux-only for now) |
| `tests/harness/` | Docker test harness: hardened-container fixture + smoke tests |
| `infra/` | Dev scripts, Dockerfiles, CI helpers |
| `docs/` | ADRs, design notes, runbooks |

## 1b. Development

The [SA-11 / SA-12 runtime guide](runtime/README.md) covers static builds,
configuration, managed Docker lifecycle, the echo-only loop and five-image tests.

Prerequisites: `just`, `uv`, Rust toolchain (rustup), Node ≥ 20, `pnpm`, and
Docker for the test harness and e2e only. Full setup:
`docs/runbooks/dev-environment.md`; Docker/WSL2 setup: `docs/dev-setup.md`.

| Command | What it does |
| --- | --- |
| `just lint` | ruff + mypy (Python), `cargo fmt --check` + `clippy -D warnings` (Rust), eslint + prettier (UI), JSON Schema check |
| `just test` | pytest (Python), `cargo test` (Rust), vitest (UI); Docker-dependent e2e tests are excluded by default |
| `just build` | `cargo build` (Rust runtime), `tsc --noEmit && vite build` (UI) |
| `just fmt` | auto-format Python (ruff), Rust (cargo fmt), UI (prettier) |
| `just e2e` | all Docker-dependent tests (`pytest -m docker`); Linux or WSL2 only |
| `just test-docker` | Docker harness smoke tests: start hardened containers, assert flags, remove them |

Per-area recipes exist (`just py-lint`, `just rust-test`, `just ui-build`, …) —
see `just --list`.

CI (`.github/workflows/ci.yml`) runs `lint`, `test` and `build` jobs on both
`ubuntu-latest` and `windows-latest` for every PR, plus a Linux-only `e2e` job
for Docker-dependent tests. Caches: cargo (rust-cache), pnpm (setup-node), uv
(setup-uv).

Contributions: conventional commits required (`CONTRIBUTING.md`); PRs need one
review, green CI on both runners, no force-pushes (`docs/runbooks/repo-admin.md`
has the exact branch-protection settings).

## 2. System overview

```
┌───────────────────────────── HOST (user machine) ─────────────────────────────┐
│  Desktop UI (Tauri)  <──IPC──>  Supervisor (Python)                           │
│   chat, live feed,               ├─ Policy engine (rules, presets)            │
│   controls, rule editor,         ├─ Judge client (v2, local model)            │
│   dashboards, reports            ├─ Broker: files / host tools / installs     │
│                                  ├─ Model proxy  ───────────────┐             │
│                                  ├─ Audit log (hash chain)      │             │
│                                  └─ Session analyzer            │             │
│            127.0.0.1:<free port> + session token                │             │
│  ┌─────────────── DOCKER CONTAINER (hardened) ───────────┐      │             │
│  │ Sentinel (root, PID 1)  <-- seccomp notify fd         │      │             │
│  │ Agent runtime (non-root, no_new_privs)                │      │             │
│  │   agent loop -> tools (shell, file, net, host-request)│      │             │
│  └───────────────────────────────────────────────────────┘      │             │
└─────────────────────────────────────────────────────────────────┼─────────────┘
                                                                  ▼
                                              Your Gateway (server) -> OpenAI / Google / Anthropic
```

The agent can reach exactly one thing outside the container: the supervisor's localhost port. Everything else (model calls, file requests, host tools) goes through it.

## 3. Components

### 3.1 Desktop UI

- Chat with the agent, image/environment picker, session start/stop.
- Live feed: each event shows time, type, command/path/host, verdict (allow, deny, source: rule or judge), and a manual override button.
- Controls: pause, kill, rule editor, preset selector, "fresh container" toggle.
- After session: dashboards and AI report.

### 3.2 Supervisor (Python, host)

Runs as a local service the UI controls. Responsibilities: start/stop containers (Docker SDK), open a free port on 127.0.0.1 per session, authenticate the container with a one-time session token, route every event through the policy engine, write the audit log, serve the UI over local IPC.

The [SA-9 supervisor skeleton](docs/design/supervisor-sessions.md) provides an
authenticated FastAPI lifecycle API and SA-7 WebSocket endpoint. It enforces
one live session across `created`, `running` and `paused`, with `stopped` terminal.
Run it with `uv run saw-supervisor`; Docker and policy execution remain separate work.

### 3.3 Policy engine

The [SA-13 pure policy core](docs/policy-semantics.md) provides immutable rule
snapshots, confined glob matching, default deny and opt-in v1 supervisor integration.
Policy-file loading/reload and broker execution remain separate work.

Evaluation order for every event:

1. Hard-deny rules (never overridable by the judge).
2. Allow rules.
3. v1: no match means **deny**. v2: no match goes to the AI judge.
4. Manual override from the UI wins and is logged as such.

### 3.4 Brokers

- **File broker.** Agent asks for a path. Policy/judge decides. On grant, a read-only copy is placed in the container. The agent submits a new version as a patch or file. Policy/judge reviews the diff and content (including secret scanning) before anything reaches the host.
- **Host tool broker.** Agent requests an arbitrary host command or install. Stricter rule set than in-container actions (default deny, dangerous patterns hard-denied). Runs on the host with a restricted environment, a timeout, and captured output returned to the agent.
- **Network broker.** Outbound connections from the container pass through a supervisor-controlled egress proxy (see 5.3).

### 3.5 Model proxy and gateway

The [SA-18 account/auth design](docs/design/gateway-auth.md) and
[auth deployment runbook](docs/runbooks/gateway-auth.md) cover the gateway's
Postgres accounts, verified email, rotating credentials, abuse limits and secrets.

The [SA-17 gateway runbook](docs/runbooks/gateway-staging.md) covers the FastAPI
skeleton, Postgres migrations, pass-through logging rules and Render staging.
The [SA-19 Claude runbook](docs/runbooks/gateway-claude.md) describes authenticated
chat, normalized content blocks, SSE events and the optional staging tool smoke test.

- Agent sends `model.request` over the authenticated session WebSocket. The supervisor opens HTTPS `/v1/chat` with its in-memory user access token and streams normalized `model.event` replies. The [SA-24 runbook](docs/runbooks/model-proxy.md) covers configuration, credential refresh handoff and cancellation. Provider keys stay in the gateway.
- Gateway (server): user auth, provider adapters (OpenAI, Gemini, Anthropic behind one internal interface), per-user rate limits and usage metering, pass-through by default (store usage metadata only). Billing is a plug-in module, decided later.
- Provider terms to respect: use API keys under your own commercial accounts. Do not route consumer-subscription logins through the product.

### 3.6 Container and agent runtime

- Catalog images (Ubuntu+Python, Node, build tools; ML stack is future scope). Build the v1 catalog with `bash infra/dev/build-catalog.sh`; the app injects a static agent runtime binary and the sentinel into any image at start (bind-mounted read-only), so images stay plain.
- Hardening: non-root agent user, `no_new_privs`, all capabilities dropped, resource limits, no Docker socket, no privileged mode. SA-11's MVP uses a writable root by default for user-owned installs/state, with an explicit `read_only` switch; the Sprint 1 harness remains read-only. See the [Docker lifecycle guide](docs/runbooks/docker-lifecycle.md) for enforced flags and limits.
- Agent loop: model call (via proxy) -> tool calls -> results -> repeat. Tools: shell, file request/submit, host request, HTTP.
- State: container is committed or kept stopped between sessions by default. Toggle for fresh.

### 3.7 Audit log and analysis

- Append-only JSON Lines on the host, outside the container. Each record includes `prev_hash` and `hash = SHA256(prev_hash || canonical_json)`. The [v1 contract](schemas/README.md#audit-records) specifies digest encoding and canonicalization. The UI verifies the chain on open and flags tampering.
- Record: `id, ts, session, event_type, payload, rule_hits, judge{scores,verdict}, final_verdict, source (rule|judge|override), latency_ms`.
- Dashboards: counts, allowed vs denied, risk timeline, top denied categories, file/network/host-tool activity.
- Session reports: the local dashboard uses audit data without a model. After a session stops, the user can authorize Claude Desktop with a one-use, 10-minute code to fetch a redacted summary and write a report. See [SA-64 session reports](docs/design/session-reports.md).

## 4. Localhost channel

- WebSocket (JSON messages), with a random 256-bit session token in the handshake header and its authorization rechecked before every message. [SA-10](docs/design/supervisor-sessions.md) assigns each session a distinct OS-selected loopback port, retains only the token hash, and rejects/logs missing or wrong credentials.
- The [ADR-0006 platform adapter](docs/adr/ADR-0006-container-host-channel.md) uses a per-session Unix socket on native Linux and `127.0.0.1:<free port>` on Windows Desktop; no wildcard TCP bind is used.
- Container reaches the host via `host.docker.internal` (Docker Desktop) or the host-gateway address (Linux). Linux binding to the bridge address vs a mounted Unix socket is decided in Spike A.
- Message types: `model.request`, `file.request`, `file.submit`, `host.request`, `net.connect`, `exec.request`, `verdict`, `event`, `heartbeat`.
- Legacy envelopes use the [v1 contract](schemas/README.md). The current runtime explicitly negotiates the [v4 contract](schemas/v4/README.md) for model streaming and retains the v3 tool channel. Audit `event` messages go only to the trusted UI.
- Verdict returned to the agent: `{id, allow: bool}` only. No reason, no rule name.
- Heartbeat loss or sentinel death means the supervisor kills the container (fail closed).

## 5. Interception ("everything")

Three layers, so no single failure opens the sandbox.

### 5.1 Tool-level (agent runtime)

The agent's shell tool sends the command and the script contents to the supervisor before executing. This catches intent early and gives the judge the richest context.

### 5.2 Syscall-level (sentinel + seccomp user notification)

- A launcher installs a seccomp filter with `SECCOMP_RET_USER_NOTIF` for `execve`, `connect`, `unlink*`, `rename*`, `open*` (write modes), `mount`, `ptrace`, `bpf`, and similar. It passes the listener fd to the root-owned sentinel, then execs the agent as a non-root user.
- The kernel pauses each notified syscall until the sentinel replies. The sentinel forwards a summary to the supervisor and applies the verdict. A hot-path cache of rule-decided results keeps latency low.
- The agent cannot kill or inspect the sentinel (different uid, no ptrace).
- Known pitfalls: TOCTOU on pointer arguments (mitigate by copying args and using `SECCOMP_IOCTL_NOTIF_ADDFD` where needed, and by deny-by-default for exotic syscalls), and Docker's CLI does not expose notify listeners, so the launcher installs the filter itself inside the container.

Spike B is complete: [measured findings](docs/design/spike-b-seccomp.md) cover
Linux Docker Engine and Docker Desktop/WSL2, sentinel capability requirements,
failure behavior, latency, and the remaining TOCTOU limits of pointer-based
`CONTINUE` decisions.

### 5.3 Network

All egress goes through a supervisor-controlled proxy (container network set to route only to it). Each connection is logged with destination, SNI/host, bytes, and judged. TLS content is not inspected by default.

### 5.4 Latency rule

The AI judge is never in the per-syscall hot path. Rules decide syscalls. The judge sees higher-level events: commands, scripts, file writes, host requests, and new network destinations.

## 6. Policy system

```yaml
version: 1
preset: balanced
hard_deny:
  - match: {exec: "rm -rf /*"}
  - match: {path_glob: ["~/.ssh/**", "**/.env", "**/id_rsa*"]}
  - match: {syscall: [mount, bpf, ptrace]}
allow:
  - match: {exec_glob: ["ls*", "cat*", "python*", "pip install*", "git status"]}
  - match: {net_host: ["pypi.org", "registry.npmjs.org"]}
host_tools:
  default: deny
  allow:
    - match: {exec: "git"}
default: deny   # v2: default: judge
```

- Presets: strict, balanced, permissive. All are signed/versioned files.
- GUI rule editor reads and writes the same files. Policy files can be shared across a team (import/export now, server sync later).
- Rule engine matches on normalized commands (shlex parse, resolve aliases, expand obvious obfuscation such as `base64 -d | sh`, `eval`, command substitution). Unparseable means deny.

## 7. AI judge (v2)

**Task.** Multi-label classification plus allow/deny verdict.

- Input: event text (command or script, file path/diff, host request) + context window (last N events, working directory, user's task text, event type).
- Output: probability per category (file destruction, exfiltration, secret access, privilege escalation / escape, resource abuse, risky install / config change) and `P(allow)`.
- Decision: allow only if `P(allow) > 0.5` **and** no category above its threshold. Exactly 50/50 or anything uncertain, timeout, or model error means decline. Thresholds are calibrated (temperature scaling) and tunable in presets.

**Model.** Small transformer encoder, 20 to 60M parameters, byte-level or small BPE tokenizer trained on shell and code text, context 1 to 2K tokens. Trains on one consumer GPU. Inference via ONNX Runtime (GPU if present, CPU fallback). Target under 100 ms on CPU for typical inputs.

**Data (synthetic).**

1. Scripted generators: templates for destructive and safe commands across shells, languages, and tools, with parameter variation.
2. LLM-generated: ask cloud models for realistic agent sessions, benign and adversarial, with labels and rationales; verify with rules and spot checks.
3. Obfuscation augmentation: base64, hex, variable splitting, aliases, heredocs, `python -c` wrappers, encoded URLs.
4. Context-dependence pairs: the same command safe in one context and destructive in another.
5. Held-out adversarial test set written by a separate red-team pass. Never train on it.

**Evaluation.** Recall on destructive classes first (target above 99% on known patterns, tracked per category), then false-decline rate on benign dev workflows. Report both. Version and sign every model file, and log the model version in each record.

**Improvement loop.** Logged sessions plus manual overrides become labeled data for later retraining (requires user consent under the data policy).

## 8. Request lifecycle (example)

1. Agent tool wants `pip install foo && python run.py`.
2. Runtime sends `exec.request` with command, working dir, task context.
3. Policy: parsed into two commands. `pip install foo` matches an allow rule. `python run.py` matches an allow rule, but the script path was modified by the agent, so the file broker sends the script content for review (v1: rules scan for hard-deny patterns; v2: judge).
4. Verdict `{allow: true}` returns. Process starts. Syscall layer continues to enforce.
5. Any denied syscall inside returns an error to the process and a bare `deny` to the agent.
6. All steps are written to the hash-chained log and shown in the live feed.

## 9. Threat model (short)

| Threat | Mitigation |
| --- | --- |
| Agent tries to disable interception | Sentinel in a separate uid, no ptrace, kill on heartbeat loss |
| Container escape | No privileged, no Docker socket, caps dropped, seccomp, kernel updates, optional gVisor later |
| Prompt injection from web content | Judge sees context, rules hard-deny secret and exfiltration patterns |
| Host command abuse | Separate stricter host policy, timeouts, restricted environment |
| Secret leak to models | Redaction before report generation, secret scanning on file grants and writes |
| Log tampering | Hash chain stored outside the container, verified on load |
| Probing the rules | Bare refusals, no reason strings |
| Gateway abuse | Per-user auth, rate limits, metering |

Residual risk to state plainly: an AI judge can be wrong, and host-command access is the most dangerous channel. Keep host rules strict and the judge's thresholds conservative.

## 10. Platforms

- **Linux:** Docker Engine. Full seccomp notify support on modern kernels.
- **Windows:** Docker Desktop with WSL2 backend. The containers run in a Linux VM, so the same seccomp mechanism applies. Host tools run on the Windows host through a Windows-specific executor (separate rule set). Spike B verifies the notify mechanism and `host.docker.internal` behavior on WSL2.

## 11. Data and privacy

- Local: logs, policies, session history, judge model, saved container state.
- Gateway: prompts pass through; by default only usage metadata is stored. Add retention or training use only with explicit opt-in and a documented policy.

## 12. Tech stack

- UI: **Tauri** (small, Rust shell, good for Windows + Linux) with React/TypeScript. Electron is the fallback if the team needs Node-only tooling. The Python supervisor ships as a bundled sidecar (PyInstaller or similar).
- Supervisor: Python, FastAPI/WebSockets, `docker` SDK, `pydantic`, SQLite for session index.
- Sentinel/launcher: small static binary (Rust or Go) because it must run in any image.
- Judge: PyTorch for training, ONNX Runtime for inference.
- Gateway: Python (FastAPI) or Go, Postgres, provider adapters.

## 13. Roadmap (team of 2 to 5)

| Phase | Scope |
| --- | --- |
| 0: Spikes (2-4 wks) | A: container-to-host channel on Linux and Docker Desktop. B: seccomp notify with sentinel on Linux and WSL2. C: agent loop + proxy with one provider. |
| 1: Core v1 | Supervisor, policy engine, tool-level and file/host brokers, egress proxy, audit log, UI live feed, presets, rule editor, gateway MVP (one provider) |
| 2: Hardening v1 | Syscall layer, all three providers, dashboards, AI report, policy sharing, installers, red-team |
| 3: Judge data | Synthetic data pipeline, labeling, eval sets |
| 4: Judge v2 | Training, calibration, ONNX integration, judge in the decision flow, A/B against rules-only |
| 5: Later | Team server (policy sync, central audit), billing, retraining loop |

## 14. Open items to confirm during spikes

1. Container-to-host channel on native Linux (bridge address vs mounted Unix socket).
2. Seccomp user-notify behavior and performance under WSL2 and common images (including musl/Alpine).
3. Windows host-tool executor design and its rule set.
4. How much of the file and network event stream the AI judge should see in v2 (context window budget).
5. Gateway billing model and data-retention policy.
