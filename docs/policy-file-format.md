# Policy file format (SA-21)

Policy YAML is validated by `sa-policy validate <file>`. The loader rejects unknown
fields, custom YAML tags, anchors, aliases, duplicate keys and files larger than
1 MiB. Rule order is retained. `preset` is metadata only; it does not load or merge
another file. The built-in hard-deny floor is added by the loader and cannot be
removed by a policy file.

```yaml
# File contract version. Version 1 supports deny-only defaults.
version: 1
# Descriptive metadata; it does not select a shipped policy.
preset: balanced
# Hard-deny rules are checked before all allows.
hard_deny:
  - id: deny-secret-files
    note: Keep common secret files inaccessible.
    match:
      kind: path
      glob: "**/.env"
# User allow rules use the explicit SA-13 matcher shape.
allow:
  - id: allow-readme
    match:
      kind: path
      glob: "**/README.md"
# Host tool authorization is separately default-deny.
host_tools:
  default: deny
  allow:
    - id: host-git-status
      match:
        kind: host_tool
        command: git
        argv: [status]
# No match is denied in v1.
default: deny
```

## Fields

- `version`: required integer `1`.
- `preset`: required metadata value: `strict`, `balanced`, or `permissive`.
- `hard_deny`, `allow`: ordered lists of rules. A rule has a required unique `id`,
  optional `note`, and `match`.
- `host_tools`: required object with `default: deny` and optional ordered `allow`
  rules. These rules require `kind: host_tool`.
- `default`: required `deny`. `judge` is reserved for a future format version.
- `match`: `exec` uses `binary` and optional `argv`; `host_tool` uses `command`
  and optional `argv`; `path` uses `glob`; `network` uses `host`, `ports`, and
  `protocol`; `syscall` uses `names`. These are the current SA-13 matchers.

Rule IDs must match `^[a-z0-9][a-z0-9._-]{0,63}$`. IDs beginning `floor.` are
reserved for built-in rules. Validation warnings do not invalidate a file.

The README §6 sketch predates SA-13's discriminated matcher API and shows legacy
keys such as `exec_glob` and `path_glob`; those keys are not accepted here.
