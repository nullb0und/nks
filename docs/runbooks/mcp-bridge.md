# Local MCP bridge

Claude Desktop or Claude Code starts the supervisor binary with `mcp` as its
first argument. The development entry point is `uv run saw-supervisor mcp`.
`sa-supervisor` is also available as a Python console command. The native
sidecar uses the same `mcp` subcommand.

In SAW, open **Home** and select **Open Claude setup**. Install the extension
if the wizard shows an MCPB file. Use either the extension or the config file
for Claude Desktop.

1. Select **Show extension file** in SAW. In Claude Desktop, open **Settings**
   → **Desktop app**, then select **Manage** next to **Extensions**. Older
   versions list **Extensions** directly under **Settings**.
2. Under **Advanced settings**, select **Install extension** (**Install
   Extension** in the Ubuntu beta), choose the MCPB and follow the prompts.
   In the extension settings, choose the installed
   supervisor shown by SAW as the **SAW bridge executable**. Enter **SAW state
   directory** only if the wizard shows a custom path. The bundled launcher
   runs that installed binary with the `mcp` subcommand.
3. Select **Test connection**, then ask Claude to call `session_info` using the
   Sandbox tools. The indicator turns green when a new authenticated call
   arrives. Start a session on SAW Home when you want to use the tools.

You can always allow the SAW tools in Claude Desktop. The supervisor still
checks the policy for each call. Manual approval keeps Claude Desktop’s
per-call prompt. SAW controls calls through its own tools. Disable other local
extensions and built-in tools with shell or file access while using the
sandbox. [Claude Desktop extension settings](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)

### Config file and Claude Code

Quit Claude Desktop first. Choose **Connect automatically** and confirm the
path shown in the native dialog. SAW saves an exact backup of any existing file
before updating `mcpServers.sandbox` atomically. It leaves invalid JSON and
conflicting entries in place and displays the backup path for invalid JSON.
**Disconnect** removes an entry only if it matches the installed bridge
configuration. Quit and reopen Claude Desktop after a change. To disconnect an
installed MCPB, remove it in Claude Desktop’s Extensions settings.

- Windows uses `%APPDATA%\Claude\claude_desktop_config.json`. For the Microsoft
  Store package, SAW also checks its `LocalCache\Roaming\Claude` profile under
  `%LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc`.
- Ubuntu uses `${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json`.
  [MCP local-server guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers)

For Claude Code, select **Copy command** and run it in PowerShell on Windows
or a terminal on Linux. The command uses the verified
`claude mcp add --scope user --transport stdio sandbox -- <bridge> mcp` form
and supplies the configured state directory if needed. Test it using the same
wizard. [Claude Code MCP commands](https://code.claude.com/docs/en/mcp)

For manual Claude Desktop setup, place the following entry under
`mcpServers.sandbox`. Substitute the paths shown in the wizard.

```json
{
  "command": "/absolute/path/to/supervisor",
  "args": ["mcp", "--state-dir", "/absolute/path/to/saw-state"]
}
```

The bridge defaults to `SAW_STATE_DIR` or `~/.saw`. It asks the user to open
SAW when discovery is missing or the supervisor cannot be reached. Opt in to
launching the installed desktop app with `--launch-app /absolute/path/to/app`.
The executable path comes from local launch configuration.

### Build the bundles

Run `uv run --locked python infra/dev/build_claude_extension.py` on each
native platform with Rust and Node installed. The script pins Anthropic’s
`@anthropic-ai/mcpb` 2.1.2 CLI, sets the version from the Tauri app, and
validates the MCPB 0.3 manifest while packing. Run it with `--verify` after
building the supervisor sidecar to check that the bundled launcher starts the
installed bridge over stdio. It stages the platform bundle
and an installer resource overlay under `ui/src-tauri/target/mcpb`. Pass
`--config src-tauri/target/mcpb/tauri.conf.json` to `pnpm --dir ui exec tauri build`
when building the installer. The Desktop supervisor workflow includes the
extension in the installer and uploads the standalone MCPB per platform.
[MCPB manifest and tooling](https://github.com/modelcontextprotocol/mcpb)

## Discovery and session binding

- The supervisor publishes `mcp/endpoint.json` under its data directory.
  Linux uses mode 0600. Windows inherits the user-only ACL on the private
  MCP directory. The discovery record selects an IPv4 loopback port and a
  dedicated bearer token. Treat the record as a local credential.
- The bridge reads discovery for every call. A supervisor restart publishes
  a fresh token. In-flight calls fail on disconnect. The next call uses the
  new endpoint, so the MCP client can stay open. Major-version mismatch
  prompts an extension update.
- The desktop requests authenticated graceful shutdown so the supervisor
  can remove discovery. A forced process kill can leave a stale record.
  On restart the new supervisor acquires the directory lock and atomically
  replaces it.
- Only a running session accepts calls. The supervisor limits that session
  to four concurrent calls, 30 queued calls, and 120 calls per rolling
  minute. Calls arriving without a running session get the catalog no-session
  result before argument validation. Queued calls retain their original session
  identity and return exactly `Request declined.` if that session stops after
  admission.
- The PID and bearer token stay off the MCP wire. `GET /mcp-status` is a
  UI control endpoint with the last reported client, last tool call time,
  and active session. A known client is included in a new audit header.
  The live feed shows the client that made each MCP call and the latest
  `begin_task` summary. A tool call before session start shows a banner
  on Home and returns a no-active-session error to the client.
- The bridge forwards cancellations to the originating supervisor. The
  supervisor cancels the bound task. SA-59 uses that cancellation at the
  executor boundary to stop its process group.

## Verify

Start SAW and start a sandbox session in the desktop app. Configure the
stdio bridge in the client, then call `session_info`. The result contains
the project name, image, policy name, original start time, and SAW version. Restart SAW,
start a new session, and call `session_info` again from the same MCP client.

The bridge advertises the SA-56 catalog. `run_command`, `read_file`, and
`write_file` use the supervisor's policy and durable audit pipeline.
`begin_task` records a redacted summary and `session_info` returns session
metadata. Both require policy approval. Project tools and reporting return
a fixed decline pending their handlers.

The desktop starts with `model_gateway` disabled. The MCP connection test
needs no gateway or provider key. Set `SAW_MODEL_GATEWAY=1` before launching
the desktop to enable gateway sign-in and chat.

## Command inspection and output

MCP command inspection authorizes every static branch before execution,
including branches the shell could skip. Redirects, pipelines, substitutions,
background jobs and unsupported shell effects decline. The MCP adapter also
declines `setsid`, `disown`, `at`, `batch`, `systemd-run`, `daemonize`,
`start-stop-daemon`, `screen`, `tmux`, and `coproc`, including wrapped forms.
The existing runtime adapter retains its behavior.

The MCP command snapshot uses POSIX paths and the session's existing ordered
rules. The Ubuntu/Debian catalog tools use `/bin`, `/usr/bin`, `/sbin`, and
`/usr/sbin`; the official Node image also supplies `/usr/local/bin`.
These executable roots and `/workspace` confine binary paths, while the caller's
cwd is confined separately to `/workspace`. Rules still decide whether an
executable and its arguments are allowed. Explicit state-writing commands
`mkdir`, `touch`, `tee`, `cp`, `mv`, `rm`, `truncate`, and `install` decline
when a literal path argument normalizes beneath `/workspace/.sa`.

The MCP path inspects literal `python`, `python3`, `bash`, `sh`, and `node`
invocations followed directly by a script path and optional script arguments.
Interpreter flags before the path decline. A command word naming a script
through a relative or absolute workspace path also triggers inspection.
Scripts must normalize under `/workspace` and outside `/workspace/.sa`.
Each script gets a policy-authorized, audited executor read, complete collection
within 30 seconds and 256 KiB, and an SA-23 content scan before the command
is dispatched. Scripts called by that script, imports, and modules are not
scanned.

A scanned script can still change between its scan and execution through
something that escaped the process group, such as a double fork. Current
mitigations are the narrow sequential window, the decline list above, and
process-group kill at the end of each command. ADR-0011 defers the sentinel
and syscall layer. A follow-up ticket should bind execution to the scanned
bytes, for example with a verified immutable script artifact.

The executor keeps raw output in `/workspace/.sa/logs/<executor-operation-id>.txt`.
Log ownership and permissions are unchanged. Capture is capped at 10 MiB, and
old completed logs can be evicted. Every tool response passes through the
supervisor's SA-22 filter. `read_file` collects and scans the full file before
projecting a page, and refuses files above 10 MiB. Its buffer is the source
of the returned text, although the current wire cannot prove stable file
identity across chunk reads.

Command previews preserve complete output when available. For truncated
executor previews with known cut positions, the supervisor removes partial
tokens at cut edges before filtering the retained segments. Truncated replies
without usable cut metadata suppress both preview streams. All truncated
results include `log_path`. Output, redaction replacements, and optional
omission markers fit within the smaller of 30,720 bytes and the incoming
preview byte count. Logs are redacted again when read through `read_file`.

Follow-up tickets should bound MCP queue waiting and review end-to-end
timeouts. Up to 30 calls can queue without a deadline against the bridge's
5,405-second read timeout. The rough single-call base estimate is 648 seconds
at the maximum command timeout, including a 30-second script collection,
command authorization, the executor wait, and completion audit fallback.
An internal script read also needs policy authorization and its own completion
audit, adding up to about 20 seconds to that estimate. Scanning and result
processing add bounded-input work. Multiple script inspections add collection
and audit time, so 648 seconds is a planning estimate rather than a total
deadline enforced by the service.

```sh
uv run --locked pytest supervisor/tests/test_mcp_bridge.py tests/schemas/test_mcp_contract.py
```

`begin_task` and `session_info` require explicit session capability rules. For
example, an allow rule can use `match: {kind: capability, name: begin_task}` or
`match: {kind: capability, name: session_info}`. MCP-executor sessions without an explicit policy receive `claude-desktop-default`.
Other sessions retain their existing selection behavior. See the
[MCP policy tuning runbook](mcp-policy-tuning.md) for the proposed SA-66 checklist.

`begin_task` filters the summary before storing it or sending it to the host
feed. Each success appends a timestamped entry correlated with the bridge call
ID. The session store retains the latest 100 entries; the hash-chained audit
log retains every completed entry. Feed replay includes that full audit history,
and its header displays the latest summary as plain text.

Authorization must be durable before the task entry is appended. If completion
audit fails after the append, the call declines and the entry stays in memory;
it is not rolled back. The existing host audit fallback is attempted. Reusing
the call ID cannot append the entry again. This follows the same no-replay rule
as executor operations whose side effects have already happened.

`session_info` reads bound session metadata through policy and writes one durable
completion record before returning. It returns `project_name`, `image`,
`policy_name`, `started_at`, and the release `version`. The session strings
pass through the secret filter. It is the
only tool permitted to return the trusted policy display name. It returns no
rule data, task history, internal identifiers, hashes, or host paths.


## Tool design and acceptance

See [SA-58 MCP tools](../design/mcp-tools.md) for the per-tool pipeline, decisions,
known limits, origin/main failure proof, PR #112 merge notes and automated versus
manual evidence. The [draft PR description](../design/sa58-pr-description.md) is
local documentation only. No PR has been created.

The proposed real-stdio scenario can be run without a Claude account:

```sh
SA_EXECUTOR_BINARY=/absolute/path/to/static/executor \
SA_MCP_TRANSCRIPT_DIR=/tmp/sa58-transcripts \
uv run pytest -m docker tests/e2e/test_mcp_acceptance.py -v
```

It runs once as claude-desktop and once as claude-code. The full transcript
contains requests and responses; no token from endpoint.json is included.

## Project files over MCP

Start a Docker-backed session with a project folder. The project tools reuse the
SA-28 read broker and SA-29 atomic write path for that session.

- `list_project` takes a relative directory, with `.` selecting the project root.
  It returns up to 2,000 visible names and kinds after read-policy filtering.
- `open_project_file` copies an approved file to its root-owned, read-only
  `/host/` path and returns its grant hash as the opaque `version`. Text is
  redacted before truncation to 256 KiB. Binary files return metadata only.
- `propose_project_change` takes that version and either up to 1 MiB of replacement
  UTF-8 content or a `/workspace/` source. The executor reads workspace text, and
  the SA-29 archive check verifies the matching bytes and source file mode.
  Both sources pass the existing grant, host conflict, policy, secret, content,
  growth and type checks before a durable approval and atomic replacement.
  Success returns a new version and line counts. Backups and full diffs remain
  in the local session store and are available in the live feed.

Conflicts and policy denials both return `Request declined.`. The local audit
feed contains the detailed reason. Project file bodies are excluded from audit
records, while approved diffs are stored separately for the user's drawer.

Run the broker and route tests with
`uv run pytest supervisor/tests/test_mcp_project.py supervisor/tests/test_file_broker.py supervisor/tests/test_file_write_back.py`.
For real stdio and container permissions, set `SA_EXECUTOR_BINARY` to the current
static executor and run
`uv run pytest -m docker tests/e2e/test_project_mcp_stdio.py`.
