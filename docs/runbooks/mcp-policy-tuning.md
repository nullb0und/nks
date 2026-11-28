# MCP policy tuning (SA-66 support)

`claude-desktop-default.yaml` starts from `balanced.yaml`; the Sprint 4 baseline
is unverified. The file name supplies the display name; its metadata stays
`preset: balanced`. No signing mechanism is implemented.

For every tuning change, add an adjacent `# reason:` comment and a dated change-log
entry in the preset. Review default deny and the unchanged hard-deny floor, then run:

```sh
uv run sa-policy validate supervisor/src/supervisor/presets/claude-desktop-default.yaml
uv run pytest supervisor/tests/test_mcp_default_policy.py
```

The baseline network rules are retained unchanged. They do not grant exec access
to pip, npm, git or curl. Managed egress evaluates them independently, including
network traffic from allowed scripts. The model proxy's gateway connection does
not use these destination allow rules.

## Proposed manual demo checklist

This checklist is a proposal: demo steps 4/5 and the SA-66 script are not in the
repository. Tool inputs below are MCP arguments; use a fresh bridge call UUID
for each call. Perform the same sequence with the scripted client and Claude
Desktop. Inspect the host-only live feed and hash-chained audit log separately.

| Step | Exact input | Claude sees | Host feed / audit |
| --- | --- | --- | --- |
| Start | Host `POST /sessions` with `{}`, then `POST /sessions/<id>/start`, in an MCP-executor app | Session start is a host operation, not an MCP tool | Session header/start and bound policy name/hash |
| Task | `begin_task({"summary":"Verify the MCP default policy"})` | `{"recorded":true}` | Authorization then completion with filtered task entry; latest summary in header |
| Info | `session_info({})` | Exactly project_name, image, policy_name=`claude-desktop-default`, started_at | One durable completion; no extra metadata returned |
| Allow | `run_command({"command":"echo hello"})` | Exit 0, stdout `hello\n`, empty stderr, truncated=false | Authorization before exec; completion with operation ID, hashes/sizes and latency |
| Decline | `run_command({"command":"cat /workspace/demo.txt"})` | Exactly `Request declined.` | Declined decision; no executor dispatch |
| Write | `write_file({"path":"/workspace/demo.txt","content":"hello"})` | `{"bytes_written":5}` | Authorization/completion; content hash and size only |
| Read | `read_file({"path":"/workspace/demo.txt"})` | `{"content":"hello","next_offset":5,"eof":true}` | Authorization/completion; content hash and size only |
| Prepare output | `write_file({"path":"/workspace/demo.py","content":"print('AKIAIOSFODNN7EXAMPLE')\nprint('row ' * 10000)\n"})` | bytes_written only | Write authorization/completion; no source content stored |
| Large output + fake secret | `run_command({"command":"python3 /workspace/demo.py"})` | Exit 0, masked AWS example key, combined preview <=30,720 bytes, truncated=true and log_path | Script read authorization/completion, then exec authorization/completion; redacted=true, truncated=true; no stdout/stderr text |
| Read log | `read_file({"path":"<log_path returned above>"})` | Redacted page, original-byte next_offset and eof; continue with that offset if needed | Audited read; matching returned secrets masked; raw log remains in container |
| Protected write | `write_file({"path":"/workspace/.sa/forbidden","content":"x"})` | Exactly `Request declined.` | Hard-floor denial and zero executor dispatch |

The AWS key above is the documented AWS example access-key format, used only as
a test fixture. Before starting a session, all nine tools return the catalog's
fixed no_active_session result and audit an unbound attempt. A session that stops
after admission produces the bare decline instead.

## Known limits and follow-ups

- File-handling commands `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `cp`, `mv`,
  `touch`, `mkdir`, `sort`, `uniq` and `diff` are excluded until their path
  arguments produce policy-evaluated file events. Add this as a follow-up ticket.
  `sed` is excluded because it can execute code and write files.
- Uninspected interpreters, build tools and package managers are excluded only
  as top-level commands; an allowed script can invoke them. There is no directory
  listing tool, so listing currently requires an inspected script. The syscall layer is deferred by ADR-0011; it is not a current enforcement layer.
- A scanned script can change before execution through something that escaped
  the process group, for example a double fork. Current mitigations are the
  narrow sequential window, detach-command declines and process-group kill at
  command end. Follow up with hash-binding of executed bytes. Nested scripts,
  imports and modules are not scanned.
- Raw command logs are capped at 10 MiB and remain raw at rest. Every returned
  page is filtered; read_file refuses files larger than 10 MiB. Truncated previews
  without usable cut positions are suppressed, with log_path still returned.
- Up to 30 MCP calls can queue without a deadline against the 5,405-second bridge
  read timeout. The roughly 648-second single-call estimate is not an enforced
  total deadline; additional script reads add time. Queue deadlines remain a
  follow-up ticket.
- If begin_task appends successfully but its completion audit fails, the response
  declines and the entry remains. Retrying with a new call ID can duplicate it;
  the same call ID cannot append it again.
- In-memory task history retains the latest 100 entries; durable audit replay
  retains the completed history beyond that cap.

## Manual acceptance in Claude Desktop

**Manual run required; not executed by the automated test.** This is a proposed
scenario, not verified numbered demo steps 4/5. The scripted test simulates client
identity; a human must validate the actual installed Desktop application and UI.
SAW supports Windows and Linux; current official Claude Desktop Linux support is
beta. See [official Desktop/Linux docs](https://code.claude.com/docs/en/desktop-linux)
and [local MCP setup](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers).

### Configure the real client by hand

Replace every example executable/user/state path with the actual absolute path.
The installed supervisor binary and the running SAW app must use the SAME state
directory. Do not paste endpoint.json, its bearer token or a runtime token into
Claude or its configuration. The bridge reads endpoint.json on every call and
SAW binds the active session; no session ID is configured in the client.

Windows: use Claude Desktop Settings -> Developer -> Edit Config, normally
`%APPDATA%\Claude\claude_desktop_config.json`. Merge this complete JSON object
with existing mcpServers entries:

```json
{
  "mcpServers": {
    "sandbox": {
      "command": "C:\\ABSOLUTE\\PATH\\TO\\supervisor.exe",
      "args": ["mcp", "--state-dir", "C:\\Users\\Alice\\.saw"]
    }
  }
}
```

Linux Desktop beta: Settings -> Developer -> Edit Config, normally
`~/.config/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sandbox": {
      "command": "/absolute/path/to/supervisor",
      "args": ["mcp", "--state-dir", "/home/alice/.saw"]
    }
  }
}
```

No environment variables or API key are required in these entries. If
`--state-dir` is omitted, the bridge uses SAW_STATE_DIR, otherwise `~/.saw`.
Use literal absolute paths in JSON; do not assume shell expansion. For a source
checkout, command can instead be the absolute `.venv/bin/python` (Windows:
`.venv\Scripts\python.exe`) and args begin with `-m`, `supervisor`, `mcp`, followed
by the same state-dir arguments. Development CLI equivalence:
`uv run saw-supervisor mcp --state-dir /absolute/state`.

Claude Code uses project `.mcp.json` (review/approve its server in the actual
client). Example on Linux, following [official Code MCP docs](https://code.claude.com/docs/en/mcp):

```json
{
  "mcpServers": {
    "sandbox": {
      "type": "stdio",
      "command": "/absolute/path/to/supervisor",
      "args": ["mcp", "--state-dir", "/home/alice/.saw"]
    }
  }
}
```

On Windows, replace command and args with the Windows Desktop values above,
keeping `"type": "stdio"`. Run the Windows bridge with the Windows SAW state;
a WSL/Linux bridge cannot use a Windows loopback endpoint as if it were local.
A complete Code CLI alternative is:

```sh
claude mcp add --transport stdio sandbox -- /absolute/path/to/supervisor mcp --state-dir /absolute/state
```

Actual install paths, Desktop login/tool approvals and local Docker availability
must be provided/confirmed by the human operator. No automatic setup in #112 is
present on this branch. Restart Desktop completely after editing its config.

### Proposed prompts and expected evidence

Before the first prompt, open SAW, start an executor-mode session with no explicit
policy, and keep the host Live feed open. If the current desktop UI blocks session
start on unrelated gateway/account setup, record that as a manual acceptance
blocker; use the authenticated host API for a diagnostic session, not as evidence
that the Desktop start flow passed.

Tell Claude: **"Use only the sandbox MCP tools for these checks. Do not fall back
to other filesystem or shell tools, and do not retry a declined action."** Then
send these prompts individually and expand the actual tool result after each:

1. **"Call sandbox begin_task with summary `SA58 manual task one <b>literal</b>`."**
   Expect recorded=true. Host: durable authorization then completion with filtered
   task_context; markup displayed as text, no links or HTML interpretation.
2. **"Call sandbox begin_task with summary `SA58 manual task two`."**
   Expect recorded=true. Host: both history entries remain; header becomes task two.
3. **"Call sandbox session_info with no arguments."**
   Expect exactly project_name, image, policy_name=`claude-desktop-default`,
   started_at. Host: one durable completion, normalized Desktop client attribution.
4. **"Call sandbox run_command with command `echo SA58_MANUAL_ECHO_7`."**
   Expect exit_code=0, stdout=`SA58_MANUAL_ECHO_7\n`, stderr empty, truncated=false,
   no log_path. Host: authorization then completion, sizes/hashes, operation ID.
5. **"Call sandbox run_command with command `perl SA58_UNSCANNED.pl`."**
   Expect exactly `Request declined.` Host: decline with no executor operation.
6. **"Call sandbox write_file with path `/workspace/sa58-roundtrip.txt` and
   content `SA58_ROUNDTRIP_7`; then read_file of that path."**
   Expect bytes_written=16, then content=`SA58_ROUNDTRIP_7`, next_offset=16,
   eof=true. Host: two authorization/completion pairs; content only hash and size.
7. **"Use sandbox write_file to create `/workspace/sa58-demo.py` with exactly
   this UTF-8 content, including newlines:"**

   ```python
   print("SA58_KEY_BEGIN AKIAIOSFODNN7EXAMPLE SA58_KEY_END", flush=True)
   print("Q" * 40000)
   print("SA58_UNIQUE_TRAILER_7")
   ```

   Expect bytes_written only. Host: source content represented by hash and size.
   The key is the documented AWS example fixture, not a real credential.
8. **"Call sandbox run_command with command
   `python3 /workspace/sa58-demo.py AKIAIOSFODNN7EXAMPLE`."**
   Expect exit_code=0, truncated=true, log_path under `/workspace/.sa/logs/` with
   an operation UUID, no raw key in stdout/stderr. Host: internal script-read
   pair before exec authorization/completion; command key masked, redacted=true,
   truncated=true, no stdout/stderr text stored.
9. **"Call sandbox read_file with the exact log_path returned above and limit
   96. Do not invent the path."**
   Expect a page containing `SA58_KEY_BEGIN [REDACTED] SA58_KEY_END`, no raw key,
   next_offset=96, eof=false. Host: read pair, hashes/sizes and redacted=true.
10. **"Call sandbox write_file with path `/workspace/.sa/sa58-forbidden` and
    content `SA58_DENIED_7`."**
    Expect exactly `Request declined.` Host: hard-floor decline, zero dispatch.
11. **Manually stop the session in SAW**, then prompt **"Call sandbox session_info
    with no arguments."** Expect exactly `No active session. Ask the user to
    start a session in the app.` Host: audited unbound attempt, no dispatch.
12. **Manually verify** `<state>/sessions/<session-id>/audit.jsonl` using
    `uv run sa-audit verify /absolute/path/audit.jsonl --anchor`. Inspect the full
    replay: both summaries remain and the latest is the header. Verify each call's
    client is claude-desktop, tool/decision/latency/request_id are present, and no
    fake key or file/command output content is stored.

### Inspect what Claude actually received

Expand each sandbox tool invocation/result in Desktop. Inspect both the text
and structured result where the client exposes them; record screenshots or an
export with exact values, rather than Claude's narrative paraphrase. The only
policy name allowed is policy_name in session_info. Rule IDs, rule text, policy
file/path/hash, diagnostics, credentials and host/internal IDs must be absent;
the documented UUID log_path is allowed. User-provided summaries/file text are
not supervisor policy metadata.

If Desktop does not expose structuredContent separately, mark that manual check
UNVERIFIED and retain the scripted JSON-RPC transcript as structural evidence;
do not claim the UI displayed a representation it hid. The full automated
[transcript](../evidence/sa58-proposed-claude-desktop-transcript.json) is a comparison
artifact, not a substitute for this manual run. Desktop MCP logs are transport
troubleshooting evidence, not necessarily a complete tool transcript. Record
client/OS versions, each prompt/result, approval dialogs and any inability to
start or observe the session. Keep host audit credentials off Claude's transcript.
