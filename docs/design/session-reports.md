# SA-64: session reports through Claude Desktop

Open **Reports**, select a stopped session, and review the local dashboard: counts
by tool and decision, task summaries, timeline, file diff statistics, and hosts.
This uses the verified local audit chain and makes no model requests.

For demo step 6, press **Generate report with Claude**, paste the copied prompt into
Claude Desktop, and ask Claude to run `get_report_data`. Paste Claude's answer into
**Paste report** and save it locally if desired. Report text is displayed as plain
text and stored privately alongside the session, independently of its sealed audit.

Codes follow the existing MCP contract: eight characters including the hyphen
(`ABCD-EFG`), expire after exactly 600 seconds, and work once. Issuing another code
for the same session revokes its previous code. Only the authenticated desktop
control API can issue codes, and only for stopped sessions with a readable audit.
Codes are held as hashes in memory; a supervisor restart invalidates them. They
are never recorded in audit arguments. Consumption happens before asynchronous
summary loading, so concurrent calls cannot reuse a code, even if loading fails.

The authenticated MCP endpoint treats report access separately from live session
tools. The code selects its stopped session even when another session is running.
Invalid, expired, used, malformed, and unavailable report requests all receive
`Request declined.` Calls are limited to 120 per minute and completion metadata
is audited outside the sealed session; successful disclosure requires that audit.

The exported summary uses an explicit field allowlist. It excludes verdict reasons,
rule identifiers, policy metadata, outputs, diffs, scripts and file contents.
Known rule identifiers from audit metadata are also removed from exported text.
SA-22 secret filtering runs before text truncation. Normalized command previews
include executable names only: arguments can contain file contents, credentials,
or policy text. Host values must contain hostname/IP characters only. File stats
come from successful audited project changes; the report does not read project
files or claim to capture unobserved filesystem changes.

Details are capped at 1,000 entries per collection and mark `truncated`; aggregate
action, file and host counts cover the full log. Authorization records are excluded
from action counts because their completion records represent the same operation.

Validation: `supervisor/tests/test_reports.py` covers expiry, replacement, concurrent
single use, stopped-only issuance, fixed refusals, redaction, summary aggregation,
local persistence after restart and symlink rejection. `ui/src/Reports.test.tsx`
covers stopped-session selection, explicit clipboard generation and saving text.
