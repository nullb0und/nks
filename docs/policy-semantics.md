# Policy evaluation semantics (SA-13)

This is the normative contract for `supervisor.policy`. It implements README §6's
hard-deny → allow → default order. Evaluation is a synchronous pure library:
it reads no files, resolves no DNS names, follows no symlinks, and executes no
commands. Logging an error goes through the caller's configured Python logger.

**Review status:** awaiting another developer's review in the SA-13 pull request.
This document must be reviewed before that acceptance criterion is marked done.

## Constructing a snapshot

```python
from supervisor.policy import ExecMatch, PolicyEvent, PolicySet, Rule

policy = PolicySet(
    rules=(Rule(id="git-status", kind="allow", match=ExecMatch(binary="git", argv=("status",))),),
    permitted_roots=("/work", "/usr/bin"),
    platform="posix",
)
decision = policy.evaluate(PolicyEvent(kind="exec", command="git", argv=("status",), cwd="/work"))
assert decision.to_verdict("request-id") == {"id": "request-id", "allow": True}
```

`Rule`, matchers and events are frozen, strict Pydantic models. Collections are
tuples, unknown fields are rejected, and booleans are not accepted as port numbers.
`PolicySet` is a frozen dataclass with immutable compiled indexes. Construction
copies/revalidates rules and roots, rejects duplicate IDs, unsupported patterns,
invalid roots/platforms, more than 10,000 rules or more than 256 roots. Invalid
configuration raises before publication; the caller must retain its last valid
snapshot. Evaluation revalidates even prebuilt event instances, including ones
created with Pydantic's unchecked construction/copy APIs.

SA-21 can construct a complete replacement and swap a reference; no evaluation
mutates a snapshot or caches prior decisions. A trusted caller can supply a
fallback callable for future judge integration. That callable must itself be
thread-safe and side-effect-free to preserve the library's pure/thread-safe contract.
File loading, signatures, preset translation and reloading are separate work.
In particular, the illustrative legacy matcher keys in `policy.schema.json`
are not silently interpreted as this library's discriminated match models.
The shared wire schemas are unchanged by SA-13.

## Inputs and matching

`PolicyEvent.kind` is one of the following. Fields from another kind are rejected.
`Rule.kind` is `hard_deny` or `allow`; `Rule.match.kind` selects an event kind.
All fields in one matcher must match. Rules never match another event kind.

| Kind | Required event fields | Matcher |
| --- | --- | --- |
| `exec` | `command`, `cwd`; optional `argv` tuple | `ExecMatch(binary, argv=None)` |
| `host_tool` | `command`, `cwd`; optional `argv` tuple | `HostToolMatch(command, argv=None)` |
| `path` | `path`; optional `cwd` for relative paths | `PathMatch(glob)` |
| `network` | `host`, `port`, `protocol` | `NetworkMatch(host, ports, protocol)` |
| `syscall` | `syscall` | `SyscallMatch(names)` |

`command` is one binary token, not shell source. Bare names such as `git` match
literally and imply no PATH lookup, alias expansion, executable identity check or
shell safety guarantee. Prefer canonical absolute binaries supplied by a trusted
resolver; a broker executing bare names must use a fixed trusted PATH. Paths in
arguments are plain text and require separate path events before any access.
Allowing an interpreter or a shell does not authorize its later operations.

Binary patterns match the entire normalized binary token. Argument patterns
match **individual complete arguments**, using exact arity: `("status",)` does not
match `("status", "--short")`. `argv=()` permits no arguments. `argv=None` permits
any argument list and should be used deliberately. Empty arguments and the empty
literal pattern are supported; `*` matches zero or more characters in an argument,
including slash characters. Arguments remain case-sensitive on both platforms.

Path patterns use precompiled `wcmatch.glob` with `GLOBSTAR`, `DOTGLOB`,
`FORCEUNIX` and explicit case-sensitive matching after canonicalization.
`*` does not cross separators; `**` as a complete component crosses zero or more
directories, including dotfiles. `?` and bracket character classes are supported.
`/work/**/.env` matches both `/work/.env` and `/work/a/.env`. A suffix pattern such
as `**/.env` still requires the event to stay inside configured roots.
Patterns are whole-string matches; no implicit basename matching is enabled.

Patterns are at most 256 characters with at most eight wildcard introducers
(`*`, `?`, `[`); event strings are at most 4,096 characters and argument lists at
most 128 entries. No raw user regex is accepted. Braces, extglobs, negation,
parentheses, pipes, environment substitution, backticks and control characters
are rejected in patterns. Literal patterns containing these characters are also
rejected. Path patterns must have no `.`/`..` components or leading `~`; repeated
separators are collapsed. Windows pattern backslashes become separators. POSIX
path patterns use forward slashes. There is no tilde or environment expansion.

Path/binary patterns permit at most one `**` component and at most one `*` in
each other component: ambiguous patterns such as `a*a*a*b` or `**/a/**` are rejected
before compilation because wcmatch's generated regex can otherwise backtrack.
Argument and host patterns use Python >=3.12's `fnmatch.translate` with atomic
star groups, avoiding repeated-star backtracking while accepting token globs.

Hosts are case-folded, one terminal DNS dot is removed, and IP literals are
canonicalized with `ipaddress`. Host patterns use whole-string `fnmatch` globbing;
`*.example.com` does not match the apex `example.com`. Ports must be in the rule's
explicit tuple (1–65535); protocol must exactly equal `tcp` or `udp`. Hosts cannot
include schemes, paths, embedded ports, whitespace or bracketed IPv6. DNS
resolution and resolved-IP/SNI consistency checks belong to the network broker.
Syscall names match exactly, with lowercase ASCII letters, digits and underscore;
no syscall wildcard or case folding is supported.

## Paths and confinement

The trusted snapshot chooses `posix` or `windows`; an event cannot change it.
There is no implicit root or current directory. Every supplied cwd, event path,
and binary containing a separator or drive marker is normalized and checked
against the configured absolute roots, using a component boundary. Thus `/work`
does not permit `/workshop`, and `/work/../etc/passwd` is denied even by an
otherwise matching broad allow rule. With no roots, all path-bearing events deny.
Network and syscall events have no implicit path dependency.

Relative paths and binaries containing separators require an absolute cwd.
Normalization joins cwd, collapses duplicate separators and `.`/`..`, then checks
roots. A path whose final normalized location is within a root is eligible;
normalization alone is not an allow decision. POSIX paths are case-sensitive and
reject backslashes and leading tilde. Repeated leading POSIX slashes become one.

Windows uses forward slashes and Unicode case folding for comparison, independent
of the machine running the evaluator. Drive letters and paths are folded before
indexing and matching. Drive-relative (`C:foo`), root-relative (`\\foo`), UNC,
device/extended paths, alternate streams (`file:stream`), trailing spaces/dots,
reserved device components, wildcard characters and short-name aliases containing
`~` are denied. This intentionally supports only conventional drive-absolute paths
and ordinary relative paths with a conventional absolute cwd.

**Symlinks and reparse points:** lexical normalization cannot establish what a
filesystem will open. A trusted broker must resolve/reject symlinks, junctions,
mount crossings and aliases and authorize the actual target before access. It must
use a safe no-follow/handle-relative operation to prevent replacement races; it
must never open the original unchecked string merely because its lexical form was
allowed. The pure engine makes no filesystem safety claim. Traversal involving
symlinks, including `link/../file`, must not be normalized by a broker before it
has established the real target. SA-13 does not implement that broker.

## Order, failures and results

1. Normalize and confine all supplied paths; malformed/unsupported input denies.
2. Check every candidate hard-deny before considering any allow.
3. A matching allow permits the event only when no hard-deny matches.
4. No match calls `fallback(event)`, which returns deny in v1.

Within a class, the first matching rule in snapshot order supplies `rule_id`.
The future fallback cannot override a hard-deny because it is never called after
a rule matches. A fallback result must be a valid `Decision` with `source=default`
and no rule ID; an exception or malformed result denies. `override` is reserved
in the result type; this engine exposes no override API.

`Decision(allow, source, rule_id, trace)` is immutable. `trace` is internal and
excluded from Pydantic serialization. Only `to_verdict(request_id)` is an agent
payload: exactly `{id, allow}`. Never send the decision object, rule IDs, notes or
internal trace to the agent. Errors log only the error class, without raw event,
exception message or traceback. Successful evaluations do not write logs.

`evaluate`, `evaluate_message` and `evaluate_all` catch evaluation/conversion
exceptions and deny. `evaluate_all` consumes at most 1,025 items, denies an empty
or oversized list, and permits only when every event permits. It stops at the
first denial; a throwing iterator also denies. A combined allow has no single
rule ID and uses `source=default` if any decision came from the fallback.

## SA-7 and SA-9 boundary

`event_from_message` projects schema-validated SA-7 payloads: exec and host
requests become their corresponding command events; file request/submit become
path events; net.connect becomes network. The adapter validates its projection
but is not a replacement for validating the complete envelope with SA-7 schemas.
`model.request`, heartbeat, verdict, audit and unknown messages are not policy
events and deny through `evaluate_message`. The sentinel can directly construct
syscall events; SA-7 has no separate syscall wire message.

The exec adapter uses the SA-20 Bash grammar normalizer for shell input. It
checks every statically identified executable in a sequence, including both
sides of conditional lists and the inner command of supported static wrappers
such as `nice` and `timeout`. The current authorization path denies effects
that need additional checks, including pipelines, groups, substitutions,
environment changes, redirects, shell interpreters and inline code. The parser
still returns inspection data for these constructs where possible. Host requests
retain their existing literal subset pending SA-40. A file request with
`destination` and a network request with a distinct SNI deny until their
additional accesses can be independently authorized by brokers.

`normalize_command` accepts `sh` and `bash`, bounds input to 64 KiB and
nesting to eight, and uses a shared 50 ms deadline for native parsing and tree
walking. Output spans use UTF-8 byte offsets. Decoded wrapper scripts inherit
their enclosing command span. A caller can supply an executable index from a
trusted guest PATH to resolve bare names. The policy adapter preserves literal
binary matching until the supervisor supplies such an index.

Shell text containing code points above U+00FF returns `Unparseable` before
native parsing, including in decoded nested scripts. This bounds inputs to
the byte-oriented character checks used by the pinned Bash scanner.

Inline interpreter text is available as `SimpleCommand.inline_code` for a
content scanner. Authorization currently denies the known interpreters because
the content scanner is not wired into this path. External sourced scripts,
unsupported options and shell constructs the normalizer cannot represent
return `Unparseable`. The fixture suite lives in
`supervisor/tests/fixtures/command_normalizer.yaml` and awaits Dev B review.

`create_app(..., policy=snapshot)` provides opt-in SA-9 integration. Existing
schema/auth/session checks run first. Only a running v1 session can receive an
allow; created/paused sessions and an omitted policy keep denying. This hook
returns an authorization verdict; it runs no tool or broker. Runtime v2 mock
behavior is unchanged. Production startup does not load a policy file yet.

## Verification and performance

```sh
uv run pytest supervisor/tests/test_policy.py supervisor/tests/test_command_normalizer.py --cov=supervisor.policy --cov-branch --cov-fail-under=90
uv run pytest supervisor/tests/test_policy_integration.py
uv run python infra/scripts/benchmark_policy.py --samples 10000
```

Rules are indexed by event kind, precedence class and first selector token:
binary, first absolute path component, full host, or syscall name. Wildcard
selectors share a fallback bucket. Candidates merge in declaration order;
literal binary/argument comparisons and literal path suffix rejection avoid
unnecessary glob calls. All globs compile at snapshot construction, outside the
evaluation hot path.

The benchmark checks a 0.2 ms p95 budget with 200 rules for an indexed hit,
indexed miss, last hit among rules sharing a binary, and a miss among 200 path
globs sharing a root. It measures individual evaluations of preconstructed events
after warmup, including normalization/validation and result construction, excluding
policy construction, wire validation, command decomposition, I/O and logging.
It is an explicit command rather than a timing assertion in the unit suite;
results depend on hardware and contention and do not claim a universal worst-case
bound for arbitrary glob sets or maximum-size events.
