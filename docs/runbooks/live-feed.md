# Session live feed (SA-26)

Open **Live feed** in the desktop app and select a session. The list includes
active sessions and sessions with a saved audit log. The counters cover the
entire selected session. Filters apply to the displayed rows and are saved in
the desktop profile. **Earlier events** pages through the audit log. Scrolling
up pauses auto-follow, and the new-event button returns to the latest row.

Select a row to open its audit record. Exec details show the SA-20 parser
output for the recorded, redacted command. File write details display a
broker-recorded `diff` field as plain text when provided by SA-29. Network
details display `bytes_sent`, `bytes_received`, `bytes` and `duration_ms`
when recorded by the host. The override action is reserved for SA-45.

## Local control API

The routes use the supervisor's loopback control bearer credential.

| Route | Response |
| --- | --- |
| `GET /event-sessions` | Live sessions and metadata from saved audit headers |
| `GET /session/{id}/events` | Latest page, up to 500 audit records |
| `GET /session/{id}/events?after_seq=N&limit=500` | Up to 500 records with `seq > N`, in sequence order |
| `GET /session/{id}/events?before_seq=N&limit=500` | Page immediately before `N`, in sequence order |
| `GET /session/{id}/events/{seq}` | The audit record and parsed exec details when available |

Use `after_seq=-1` to start at the header. `wait_ms` enables a bounded
long poll on forward requests. Each page includes `latest_seq`, `has_more`,
`has_older`, `live` and whole-session `counters`. The record's `seq` is its
original audit sequence, including session and model metadata records.
Consumers should resume from the last contiguous record after a disconnect
and use the first sequence on a page for backwards navigation.

The audit writer batches records for up to 25 ms and wakes waiting readers
after the batch is synced to disk. The UI applies incoming pages at most once
per animation frame and keeps up to 50,000 recent rows. Replay uses a byte
index over `<data>/sessions/<id>/audit.jsonl`; the index is rebuilt from that
file after restart. The platform's normal audit redaction and anchoring still
apply. See [audit verification](audit-log.md).

## Verification

```sh
uv run pytest supervisor/tests/test_audit_feed.py supervisor/tests/test_audit.py
pnpm --dir ui test
```
