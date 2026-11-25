"""Read one workspace file from a bounded Docker archive without extracting it."""

import io
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass
from time import monotonic

from supervisor.project_paths import relative_parts


@dataclass(frozen=True)
class WorkspaceFile:
    data: bytes
    executable: bool


def workspace_parts(path: str) -> tuple[str, ...]:
    if not path.startswith("/workspace/"):
        raise ValueError("Expected a workspace file")
    return relative_parts(path.removeprefix("/workspace/"))


def read_archive(chunks: Iterable[bytes], name: str, limit: int, deadline: float) -> WorkspaceFile:
    buffered = io.BytesIO()
    for chunk in chunks:
        if monotonic() >= deadline:
            raise TimeoutError
        if buffered.tell() + len(chunk) > limit + 64 * 1024:
            raise ValueError("Workspace archive exceeds limit")
        buffered.write(chunk)
    buffered.seek(0)
    try:
        with tarfile.open(fileobj=buffered, mode="r:") as archive:
            member = archive.next()
            if (
                member is None
                or member.name != name
                or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}
                or member.linkname
                or member.sparse is not None
                or not 0 <= member.size <= limit
                or member.mode & 0o7000
            ):
                raise ValueError("Expected one regular file")
            end = member.offset_data + (member.size + 511) // 512 * 512
            remainder = buffered.getbuffer()[end:]
            if len(remainder) < 1024 or any(remainder):
                raise ValueError("Unexpected entries or truncated archive")
            content = archive.extractfile(member)
            if content is None:
                raise ValueError("File content missing")
            with content:
                data = content.read(member.size)
            if len(data) != member.size:
                raise ValueError("Incomplete file")
            return WorkspaceFile(data, bool(member.mode & 0o111))
    except (tarfile.TarError, EOFError, OverflowError):
        raise ValueError("Invalid workspace archive") from None
