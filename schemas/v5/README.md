# Executor protocol v5

The runtime negotiates `sa.runtime.v5.executor` on the existing session
WebSocket and authenticates with its session bearer. The supervisor checks
that the peer belongs to the active session and accepts a single runtime.
Both sides validate v5 frames and enforce message direction. The supervisor
echoes each executor heartbeat. The runtime exits if acknowledgements stop.

| Supervisor message | Runtime reply |
| --- | --- |
| `exec.run` with `request_id`, `command`, `cwd`, `timeout_s` | `process.started` with the namespace PID and process group ID, followed by `exec.result` or `executor.error` |
| `exec.cancel` with the running command's `request_id` | The original `exec.result` with exit code 130 if cancellation won the race, or `executor.error` if cancelled before spawn |
| `fs.read` with `request_id`, `path`, `offset`, `limit` | `fs.read.result` with `content`, `next_offset`, `eof`, or `executor.error` |
| `fs.write` with `request_id`, `path`, `content` | `fs.write.result` with `bytes_written` or `executor.error` |
| `session.stop` with an empty payload | The runtime stops and closes the connection |

The supervisor assigns each operation a new `request_id`. The session and
request ID correlate replies. A cancel for an already finished or unknown
command has no effect. `exec.result` includes the exit code, stdout/stderr
preview, truncation flag, protected log path, and duration in milliseconds.
The executor uses exit code 124 for its timeout. Read offsets and limits are
in bytes. See [runtime operations](../../docs/runbooks/executor-runtime.md)
for boundaries and testing.
