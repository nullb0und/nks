"""Private, atomic discovery of the supervisor's loopback MCP listener."""

import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from supervisor import __version__
from supervisor.private_files import (
    lock_private_file,
    open_private_append,
    private_directory,
    private_file,
)

VERSION_PATTERN = r"^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:[-+][A-Za-z0-9.\-]{1,32})?$"
BRIDGE_VERSION_HEADER = "X-SAW-MCP-Version"


class McpEndpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    port: int = Field(ge=1, le=65535)
    token: str = Field(repr=False, pattern=r"^[A-Za-z0-9_-]{43}$")
    pid: int = Field(gt=0)
    version: str = Field(pattern=VERSION_PATTERN)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def compatible_version(version: str) -> bool:
    return (
        re.fullmatch(VERSION_PATTERN, version) is not None
        and version.partition(".")[0] == __version__.partition(".")[0]
    )


def endpoint_path(state_dir: Path) -> Path:
    return state_dir / "mcp" / "endpoint.json"


def load_endpoint(state_dir: Path) -> McpEndpoint:
    path = endpoint_path(state_dir)
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or (
        getattr(parent, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise OSError("Invalid MCP discovery directory")
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or (
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise OSError("Invalid MCP discovery entry")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or (os.name == "posix" and metadata.st_mode & 0o077):
            raise OSError("MCP discovery file is not private")
        data = stream.read(1025)
    if len(data) > 1024:
        raise OSError("Invalid MCP discovery file")
    return McpEndpoint.model_validate_json(data)


@contextmanager
def publish_endpoint(state_dir: Path, endpoint: McpEndpoint) -> Iterator[None]:
    path = endpoint_path(state_dir)
    if path.parent.exists() and (
        getattr(path.parent.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise OSError("Invalid MCP discovery directory")
    private_directory(path.parent)
    with open_private_append(path.parent / "endpoint.lock") as owner:
        lock_private_file(owner)
        temporary = path.parent / f".endpoint-{uuid4().hex}"
        try:
            private_file(temporary, json.dumps(endpoint.model_dump()))
            os.replace(temporary, path)
            try:
                yield
            finally:
                path.unlink(missing_ok=True)
        finally:
            temporary.unlink(missing_ok=True)
