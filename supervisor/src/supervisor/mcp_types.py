"""Generated from schemas/mcp-tools.json by infra/scripts/generate_mcp_types.py."""

from typing import Literal, Never, NotRequired, TypedDict

CONTRACT_VERSION = 1
SERVER_INSTRUCTIONS = (
    "Call `begin_task` first. All work on the user's machine must use these tools."
)

type ToolName = Literal[
    "begin_task",
    "session_info",
    "run_command",
    "read_file",
    "write_file",
    "list_project",
    "open_project_file",
    "propose_project_change",
    "get_report_data",
]


class BeginTaskArguments(TypedDict):
    summary: str


class BeginTaskResult(TypedDict):
    recorded: Literal[True]


class SessionInfoArguments(TypedDict):
    pass


class SessionInfoResult(TypedDict):
    project_name: str
    image: str
    policy_name: str
    started_at: str
    version: str


class RunCommandArguments(TypedDict):
    command: str
    cwd: NotRequired[str]
    timeout_s: NotRequired[int]


class RunCommandResult(TypedDict):
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool
    log_path: NotRequired[str]


class ReadFileArguments(TypedDict):
    path: str
    offset: NotRequired[int]
    limit: NotRequired[int]


class ReadFileResult(TypedDict):
    content: str
    next_offset: int
    eof: bool


class WriteFileArguments(TypedDict):
    path: str
    content: str


class WriteFileResult(TypedDict):
    bytes_written: int


class ListProjectArguments(TypedDict):
    path: str


class ListProjectResultEntriesItem(TypedDict):
    name: str
    kind: Literal["file", "directory"]


class ListProjectResult(TypedDict):
    entries: list[ListProjectResultEntriesItem]
    truncated: bool


class OpenProjectFileArguments(TypedDict):
    path: str


class OpenProjectFileResult(TypedDict):
    container_path: str
    content: NotRequired[str]
    version: str
    size: int
    binary: bool
    truncated: bool


class ProposeProjectChangeArgumentsWithContent(TypedDict):
    path: str
    content: str
    from_workspace: NotRequired[Never]
    version: str


class ProposeProjectChangeArgumentsWithFromWorkspace(TypedDict):
    path: str
    content: NotRequired[Never]
    from_workspace: str
    version: str


type ProposeProjectChangeArguments = (
    ProposeProjectChangeArgumentsWithContent | ProposeProjectChangeArgumentsWithFromWorkspace
)


class ProposeProjectChangeResult(TypedDict):
    version: str
    lines_added: int
    lines_removed: int


class GetReportDataArguments(TypedDict):
    code: str


class GetReportDataResultActionsItem(TypedDict):
    at: str
    tool: str
    decision: Literal["allowed", "declined"]
    command: NotRequired[str]


class GetReportDataResultFileChangesItem(TypedDict):
    path: str
    lines_added: int
    lines_removed: int


class GetReportDataResultTotals(TypedDict):
    actions: int
    allowed: int
    declined: int
    files_changed: int
    network_hosts: int


class GetReportDataResult(TypedDict):
    task_summaries: list[str]
    actions: list[GetReportDataResultActionsItem]
    file_changes: list[GetReportDataResultFileChangesItem]
    network_hosts: list[str]
    totals: GetReportDataResultTotals
    truncated: bool
