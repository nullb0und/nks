"""Lexical path safety; real symlink resolution belongs to the trusted broker."""

import ntpath
import posixpath
import re
from typing import Literal

Platform = Literal["posix", "windows"]
_WORKSPACE_STATE = "/workspace/.sa"
_COMMAND_LOG = re.compile(r"/workspace/\.sa/logs/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.txt")


def normalize_path(value: str, platform: Platform, cwd: str | None = None) -> str:
    if not value or len(value) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid path")
    if platform == "windows":
        value = value.replace("\\", "/").casefold()
        # Reject devices, UNC, root-relative, drive-relative, ADS and Win32 aliases.
        drive, tail = ntpath.splitdrive(value)
        if value.startswith("//") or ":" in tail:
            raise ValueError("Unsupported Windows path")
        if drive and (len(drive) != 2 or not drive[0].isascii() or not drive[0].isalpha()):
            raise ValueError("Invalid drive")
        if (drive and not tail.startswith("/")) or (not drive and value.startswith("/")):
            raise ValueError("Ambiguous Windows path")
        for part in tail.split("/"):
            if part not in {"", ".", ".."} and (
                part.endswith((" ", "."))
                or part.split(".")[0] in {"con", "prn", "aux", "nul", "conin$", "conout$"}
                or part.split(".")[0]
                in {f"{prefix}{n}" for prefix in ("com", "lpt") for n in range(10)}
                or any(c in part for c in '<>"|?*~')
            ):
                raise ValueError("Ambiguous Windows path component")
        if not drive:
            if cwd is None:
                raise ValueError("Relative path requires cwd")
            value = normalize_path(cwd, platform) + "/" + value
        return ntpath.normpath(value).replace("\\", "/")
    if "\\" in value or value.startswith("~"):
        raise ValueError("Ambiguous POSIX path")
    if not value.startswith("/"):
        if cwd is None:
            raise ValueError("Relative path requires cwd")
        value = normalize_path(cwd, platform) + "/" + value
    return "/" + posixpath.normpath(value).lstrip("/")


def within_roots(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)


def is_protected_workspace_write(path: str) -> bool:
    if not path.startswith("/"):
        return False
    try:
        return within_roots(normalize_path(path, "posix"), (_WORKSPACE_STATE,))
    except ValueError:
        return False


def is_protected_workspace_read(path: str) -> bool:
    return is_protected_workspace_write(path) and not _COMMAND_LOG.fullmatch(
        normalize_path(path, "posix")
    )
