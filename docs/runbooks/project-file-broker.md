# Project file reads

Pick a project folder when starting a desktop session. The default project-read
policy allows reads of regular files in that folder, subject to the immutable
denies and secret scanner. An explicit policy preset or policy file replaces
the default and must allow the relevant paths. File grants require an audited
Docker session.

Use `file_list` with `.` for the project root or with a relative directory.
Use `file_request` with a slash-separated relative file path. The supervisor
returns a copy under `/host/` after the scan passes and the verdict is durable.
It also returns the granted SHA-256 so the runtime can identify the base version.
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

## Write back and restore

Use `file_submit` with a project-relative `path`, the absolute `container_path`
of a regular file under `/workspace/`, and the `base_hash` from the read grant.
Pass `null` as the base hash to create a file in an existing directory. A
successful submit returns the new SHA-256. Use that hash for subsequent submits
or for `file_delete`. Both calls require an explicit policy match. For example,
add these rules to a project policy:

```yaml
allow:
  - id: read-notes
    match: {kind: path, glob: "**/notes.txt"}
  - id: write-notes
    match: {kind: file_write, glob: "**/notes.txt"}
  - id: delete-notes
    match: {kind: file_delete, glob: "**/notes.txt"}
```

Shipped presets provide no mutation permissions. Git metadata is always denied.
Workflow YAML, CI configs, and shell startup files require a write rule like
any other target. Script checks, secret scans, maximum size (10 MiB), executable
bit checks, and the prohibition on binary submissions apply even when a rule
allows a path. Strict and balanced also deny growth above 10× for nonempty files.
Existing CRLF files retain CRLF when the guest submits uniform LF text.

The broker checks the grant against the host immediately before writing. A
conflict or locked target gives the agent a bare refusal. Live feed shows the
failure reason to the user. The broker records authorization, syncs the original to
`<data>/sessions/<id>/backups/<change_id>/<relative-path>`, then publishes a
complete file with an atomic filesystem operation. Delete stores the original
before unlinking, including when project and audit directories are on different
volumes. The backup remains available if the supervisor is interrupted.

Diffs are stored separately in the session's `diffs/` directory. The audit records
hashes, line counts, and the change ID. The authenticated Live feed drawer loads
the diff on demand (up to 256 KiB). The broker bounds diff work for large inputs.

Restore an update or delete with the authenticated control endpoint
`POST /session/{id}/files/restore` and body `{"backup_id":"<change_id>"}`. It works
after session stop or supervisor restart. Restore checks that the target still
matches the written hash or remains absent after a deletion, then restores the
original bytes and permissions. The endpoint returns the restored SHA-256.
