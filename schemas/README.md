# schemas — shared contract

JSON Schemas are the single source of truth for wire formats and policy files.
Every component (Tauri UI, Python supervisor, Rust runtime, Python gateway)
validates against these; changes here are contract changes and must be called
out in the PR (see the PR template checklist).

- `message.schema.json` — envelope for the localhost channel (README §4)
- `verdict.schema.json` — the bare allow/deny answer the agent sees (README §4)
- `policy.schema.json` — signed, versioned policy files (README §6)
- `event.schema.json` — append-only audit log record (README §3.7)

Conventions:

- JSON Schema draft **2020-12**; every file declares `$schema` and `$id`.
- File names end in `.schema.json`.
- `$id` uses the placeholder base `https://saw.example/schemas/v1/` — replace
  once a real canonical base URL exists (ADR-worthy, not urgent).
- Validate locally with `just schema-check` (also wired into CI lint).
