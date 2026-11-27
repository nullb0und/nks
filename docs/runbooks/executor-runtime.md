# Executor runtime

The default `sa-agent` build runs inside the Linux container on Linux and
Windows hosts. The supervisor starts it, authenticates the session channel,
and calls `app.state.executor.approved(session_id, kind, arguments)` from
its trusted handler after policy approval. The method has no HTTP route.
The runtime waits for these operations and can receive four at once.

Commands run with `/bin/sh -c` in a new process group as UID/GID 10001,
with stdin closed. The shell inherits only `PATH`, `HOME`, `LANG`, and
allowlisted proxy and package manager settings. The executor bootstrap uses
`SETUID`, `SETGID`, and `KILL` in the container namespace to drop the workload
identity and clean up its process group. The session credential lives under
the root-only `/run/sa` mount. Timeout and cancellation kill the command's
process group. Stopping the session also stops the container.

Use absolute paths under `/workspace` for command working directories and
writes. Reads can also address brokered content under `/host` when mounted.
Linux `openat2` rejects traversal and symlink components. Reads accept UTF-8
text, validate the prefix and requested range, and return up to 256 KiB at
whole character boundaries. Writes accept up to 1 MiB of UTF-8 text. They sync
a temporary file in the target directory before renaming it into place.
Writes to the protected `.sa` directory and to `/host` are refused.

Each command retains up to 10 MiB of combined output under the root-owned
`/workspace/.sa/logs` mount. The reply has a combined preview of up to 30 KiB.
The tmpfs holds up to 200 MiB and evicts the oldest completed logs first to
reserve capacity for new commands. The mount is cleared with the container.
The supervisor audit records process IDs and request IDs from `process.started`.

To run the executor integration suite on Linux with the catalog image built,
run these commands from the repository root.

```sh
cargo build --manifest-path runtime/Cargo.toml --locked --release \
  --target x86_64-unknown-linux-musl -p sa-agent
SA_EXECUTOR_BINARY="$PWD/runtime/target/x86_64-unknown-linux-musl/release/sa-agent" \
  uv run pytest tests/e2e/test_executor.py -o addopts=''
```

The previous gateway agent can be built with `--features gateway-agent`.
Set `SAW_RUNTIME_MODE=gateway-agent` when starting the supervisor with that
binary. The v5 executor must be paired with the default `executor` mode.
