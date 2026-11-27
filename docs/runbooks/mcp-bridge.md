# Local MCP bridge

Claude Desktop or Claude Code starts the supervisor binary with `mcp` as its
first argument. The development entry point is `uv run saw-supervisor mcp`.
`sa-supervisor` is also available as a Python console command. The native
sidecar uses the same `mcp` subcommand.

In SAW, open **Home** and select **Open Claude setup** to get the entry for
Claude Desktop's `mcpServers` configuration. It includes the absolute path
to the bundled supervisor and any custom `SAW_STATE_DIR`. An entry for a
manual local connection test looks like this.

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
  minute. Queued calls retain their original session identity and receive
  the no-session result if it stops.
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
the project name, image, policy name, and original start time. Restart SAW,
start a new session, and call `session_info` again from the same MCP client.

The desktop starts with `model_gateway` disabled. Set
`SAW_MODEL_GATEWAY=1` before launching the desktop to enable gateway sign-in
and chat. The MCP connection test needs no gateway, provider key, or model
call.

```sh
uv run --locked pytest supervisor/tests/test_mcp_bridge.py tests/schemas/test_mcp_contract.py
```
