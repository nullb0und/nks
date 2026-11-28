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
- Uninspected interpreters, build tools and package managers are excluded. The
  syscall layer is deferred by ADR-0011; it is not a current enforcement layer.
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
