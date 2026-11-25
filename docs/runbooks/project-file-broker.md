# Project file reads

Pick a project folder when starting a desktop session. The default project-read
policy allows reads of regular files in that folder, subject to the immutable
denies and secret scanner. An explicit policy preset or policy file replaces
the default and must allow the relevant paths. File grants require an audited
Docker session.

Use `file_list` with `.` for the project root or with a relative directory.
Use `file_request` with a slash-separated relative file path. The supervisor
returns a copy under `/host/` after the scan passes and the verdict is durable.
The agent UID can read the copy. Docker owns the volume and writes root-owned
files with mode `0444` and directories with mode `0555`.

| Supervisor environment variable | Default |
| --- | --- |
| `SAW_FILE_MAX_BYTES` | 10 MiB per file |
| `SAW_FILE_SESSION_BYTES` | 200 MiB per session |
| `SAW_FILE_MAX_READS` | 1,000 reads per session |

Reads that reach content inspection consume the quota, including detections.
Listing exposes up to 2,000 entries from one directory and applies path rules
to each name. The scanner checks the bytes of requested files with offline
detect-secrets rules, including text embedded in binary files. It does not
unpack archives. The audit records the detector type for detections.

The supervisor stores the latest successful grant for each relative path in
`<data>/sessions/<id>/file-grants.sqlite`. `mtime` is the source modification
time in nanoseconds since the Unix epoch. `sha256` identifies the exact bytes
sent to Docker. The store and audit contain grant metadata only.
