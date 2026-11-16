# Verify a session audit log

The supervisor writes `<data>/sessions/<session_id>/audit.jsonl`. Use
`--state-dir` to select the data directory. Without it, the supervisor uses
`~/.saw` for audit data. The audit directory stays on the host, separate from
the runtime bind mount and the guest workspace.

```sh
uv run --locked sa-audit verify <data>/sessions/<session_id>/audit.jsonl --anchor
```

The command exits with status 1 and reports the first broken sequence number
when verification fails. Use the Python `supervisor.audit.verify` function
for the same result. Omit `--anchor` when inspecting an active session. That
checks the chain and flags an incomplete final record. Use `--anchor` for a stopped
session to compare both its record count and final hash against
`<data>/anchors.jsonl` and `<data>/session-index.sqlite3`.

The first record has sequence zero and a previous hash of 64 zeroes. Each
subsequent hash covers the previous digest as raw bytes and the UTF-8
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical record without its
`hash` field. The header includes session creation time, supervisor version,
policy snapshot hash and the Docker image ID. The policy hash or image ID is
`null` if the session has no corresponding policy or container.

One writer holds an exclusive session lock and collects batches of up to 100
records for up to 25 ms. On stop it drains the queue and syncs the log before
writing both anchors. Reopening an unfinished log verifies its chain, drops
only an incomplete final line and records the recovery. A finished session
with an anchor cannot be reopened for append. If a crash interrupts anchoring
between the two stores, strict verification reports the missing anchor.

The writer redacts common credentials and replaces events larger than 64 KiB
with a truncation marker. Model events contain numeric metadata such as byte
counts, token counts when available, and latency. Audit verification assumes
at least one trusted copy of the final anchor. An actor who controls the log
and both anchor stores can rewrite all three.
