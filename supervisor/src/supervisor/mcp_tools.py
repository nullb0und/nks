"""Adapt validated MCP calls to the supervisor's trusted request handlers."""

from collections.abc import Callable
from functools import partial
from typing import Any, cast
from uuid import UUID

from supervisor.executor import Executor
from supervisor.file_broker import FileBroker
from supervisor.mcp_supervisor import AttemptAudit, CallContext, McpToolHandler
from supervisor.mcp_types import ReadFileArguments, RunCommandArguments, WriteFileArguments
from supervisor.policy import PolicySnapshot
from supervisor.request_handler import DurableAuditSink, RequestHandler, mcp_audit_arguments
from supervisor.sessions import SessionManager

DECLINED_TOOLS = frozenset({"get_report_data"})


def build_mcp_handlers(
    handler: RequestHandler,
    executor: Executor,
    snapshot_for: Callable[[UUID], PolicySnapshot | None],
    audit_writer_for: Callable[[UUID], DurableAuditSink | None],
    audit_attempt: AttemptAudit,
    running: Callable[[UUID], bool],
    sessions: SessionManager,
    broker_for: Callable[[UUID], FileBroker | None],
) -> dict[str, McpToolHandler]:
    async def session_tool(
        name: str, context: CallContext, arguments: dict[str, Any]
    ) -> dict[str, Any] | None:
        result = await handler.handle_mcp_session(
            str(context.session_id),
            context.audit(name),
            arguments,
            snapshot_for(context.session_id),
            sessions=sessions,
            audit_writer=audit_writer_for(context.session_id),
            audit_completion=partial(audit_attempt, context.session_id),
            still_running=partial(running, context.session_id),
        )
        return dict(result) if result is not None else None

    async def run_command(context: CallContext, arguments: dict[str, Any]) -> dict[str, Any] | None:
        session_id = context.session_id

        async def dispatch(
            kind: str, payload: dict[str, Any], correlate: Callable[[str], None]
        ) -> dict[str, Any]:
            return await executor.approved(session_id, kind, payload, on_request_id=correlate)

        result = await handler.handle_mcp_command(
            str(session_id),
            context.audit("run_command"),
            cast(RunCommandArguments, arguments),
            snapshot_for(session_id),
            audit_writer=audit_writer_for(session_id),
            audit_completion=partial(audit_attempt, session_id),
            still_running=partial(running, session_id),
            dispatch=dispatch,
        )
        return dict(result) if result is not None else None

    async def read_file(context: CallContext, arguments: dict[str, Any]) -> dict[str, Any] | None:
        session_id = context.session_id

        async def dispatch(
            payload: dict[str, Any], correlate: Callable[[str], None]
        ) -> dict[str, Any]:
            return await executor.approved(session_id, "fs.read", payload, on_request_id=correlate)

        result = await handler.handle_mcp_read(
            str(session_id),
            context.audit("read_file"),
            cast(ReadFileArguments, arguments),
            snapshot_for(session_id),
            audit_writer=audit_writer_for(session_id),
            audit_completion=partial(audit_attempt, session_id),
            still_running=partial(running, session_id),
            dispatch=dispatch,
        )
        return dict(result) if result is not None else None

    async def write_file(context: CallContext, arguments: dict[str, Any]) -> dict[str, Any] | None:
        session_id = context.session_id

        async def dispatch(
            payload: WriteFileArguments, correlate: Callable[[str], None]
        ) -> dict[str, Any]:
            return await executor.approved(
                session_id, "fs.write", dict(payload), on_request_id=correlate
            )

        result = await handler.handle_mcp_write(
            str(session_id),
            context.audit("write_file"),
            cast(WriteFileArguments, arguments),
            snapshot_for(session_id),
            audit_writer=audit_writer_for(session_id),
            audit_completion=partial(audit_attempt, session_id),
            still_running=partial(running, session_id),
            dispatch=dispatch,
        )
        return dict(result) if result is not None else None

    async def decline(name: str, context: CallContext, arguments: dict[str, Any]) -> None:
        await audit_attempt(
            context.session_id,
            context.audit(name).event(
                "mcp.attempt", "unsupported_tool", arguments=mcp_audit_arguments(arguments)
            ),
        )

    async def project_tool(
        name: str, context: CallContext, arguments: dict[str, Any]
    ) -> dict[str, Any] | None:
        session_id = context.session_id

        async def dispatch(
            payload: dict[str, Any], correlate: Callable[[str], None]
        ) -> dict[str, Any]:
            return await executor.approved(session_id, "fs.read", payload, on_request_id=correlate)

        return await handler.handle_mcp_project(
            str(session_id),
            context.audit(name),
            arguments,
            snapshot_for(session_id),
            broker=broker_for(session_id),
            audit_writer=audit_writer_for(session_id),
            audit_completion=partial(audit_attempt, session_id),
            still_running=partial(running, session_id),
            dispatch=dispatch,
        )

    return {
        "begin_task": partial(session_tool, "begin_task"),
        "session_info": partial(session_tool, "session_info"),
        "run_command": run_command,
        "read_file": read_file,
        "write_file": write_file,
        **{
            name: partial(project_tool, name)
            for name in ("list_project", "open_project_file", "propose_project_change")
        },
        **{name: partial(decline, name) for name in DECLINED_TOOLS},
    }
