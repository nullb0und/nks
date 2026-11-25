"""Open project files without following filesystem redirects."""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import IO

_ESCAPE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
_DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
    f"{prefix}{digit}" for prefix in ("com", "lpt") for digit in "0123456789¹²³"
}


def relative_parts(value: str, *, directory: bool = False) -> tuple[str, ...]:
    if directory and value == ".":
        return ()
    if (
        not value
        or len(value.encode("utf-8")) > 4096
        or "\\" in value
        or ":" in value
        or _ESCAPE.search(value)
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("Invalid project path")
    parts = tuple(value.split("/"))
    if len(parts) > 128 or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("Invalid project path")
    if os.name == "nt" and any(
        part.endswith((".", " "))
        or part.split(".", 1)[0].rstrip().casefold() in _DEVICES
        or any(char in part for char in '<>"|?*~')
        for part in parts
    ):
        raise ValueError("Invalid Windows project path")
    return parts


def _normalized(path: str | Path) -> str:
    return os.path.normcase(os.fspath(path).removeprefix("\\\\?\\"))


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _create_file = _kernel.CreateFileW
    _create_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    _create_file.restype = wintypes.HANDLE
    _close_handle = _kernel.CloseHandle
    _close_handle.argtypes = (wintypes.HANDLE,)
    _close_handle.restype = wintypes.BOOL
    _file_info = _kernel.GetFileInformationByHandleEx
    _file_info.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    _file_info.restype = wintypes.BOOL
    _final_path = _kernel.GetFinalPathNameByHandleW
    _final_path.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    _final_path.restype = wintypes.DWORD
    _duplicate = _kernel.DuplicateHandle
    _duplicate.argtypes = (
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    )
    _duplicate.restype = wintypes.BOOL
    _current_process = _kernel.GetCurrentProcess
    _current_process.argtypes = ()
    _current_process.restype = wintypes.HANDLE

    def _read_fd(handle: int) -> int:
        process = _current_process()
        duplicate = wintypes.HANDLE()
        if not _duplicate(process, handle, process, ctypes.byref(duplicate), 0, False, 2):
            raise OSError("Cannot duplicate project handle")
        value = duplicate.value
        if value is None:
            raise OSError("Invalid project handle")
        try:
            return msvcrt.open_osfhandle(value, os.O_RDONLY | os.O_BINARY)
        except OSError:
            _close_handle(duplicate)
            raise

    @contextmanager
    def _windows_handle(path: Path, *, directory: bool) -> Iterator[int]:
        # FILE_SHARE_READ pins names and prevents reparse metadata changes while
        # walking. OPEN_REPARSE_POINT opens the entry itself for inspection.
        handle = _create_file(
            "\\\\?\\" + str(path),
            0x80 if directory else 0x80000000,
            1,
            None,
            3,
            0x02200000,
            None,
        )
        if handle in {None, ctypes.c_void_p(-1).value}:
            raise OSError("Cannot open project entry")
        try:
            info = (wintypes.DWORD * 2)()
            if not _file_info(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise OSError("Cannot inspect project entry")
            if info[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT or (
                bool(info[0] & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
            ):
                raise OSError("Unexpected project entry type")
            buffer = ctypes.create_unicode_buffer(32768)
            length = _final_path(handle, buffer, len(buffer), 0)
            if not 0 < length < len(buffer) or _normalized(buffer.value) != _normalized(path):
                raise OSError("Unexpected project entry name")
            yield int(handle)
        finally:
            _close_handle(handle)


@contextmanager
def _directory(path: Path, root: ProjectRoot | None = None) -> Iterator[int | None]:
    with ExitStack() as stack:
        current = Path(path.anchor)
        fd = None
        # Walk from the filesystem anchor, including every ancestor of the grant.
        for name in ("", *path.parts[1:]):
            current /= name
            if sys.platform == "win32":
                stack.enter_context(_windows_handle(current, directory=True))
            else:
                fd = os.open(
                    name or str(current),
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=fd,
                )
                stack.callback(os.close, fd)
            if root is not None and current == root.path:
                info = current.stat(follow_symlinks=False) if fd is None else os.fstat(fd)
                if _identity(info) != root.identity:
                    raise OSError("Project root replaced")
        yield fd


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _descriptor_path(fd: int, expected: Path) -> None:
    if os.readlink(f"/proc/self/fd/{fd}") != str(expected):
        raise OSError("Project entry moved")


class ProjectRoot:
    def __init__(self, value: str) -> None:
        path = Path(value)
        if not path.is_absolute() or (os.name == "nt" and len(path.drive) != 2):
            raise ValueError("Project root must be local and absolute")
        self.path = Path(os.path.abspath(path))
        self.identity = self._root_identity()

    def _root_identity(self) -> tuple[int, int]:
        with _directory(self.path) as fd:
            if fd is not None:
                _descriptor_path(fd, self.path)
                return _identity(os.fstat(fd))
            return _identity(self.path.stat(follow_symlinks=False))

    def resolve(self, parts: tuple[str, ...]) -> Path:
        candidate = self.path.joinpath(*parts)
        resolved = _normalized(os.path.realpath(candidate, strict=True))
        root = _normalized(self.path)
        if os.path.commonpath((root, resolved)) != root or resolved != _normalized(candidate):
            raise OSError("Project path redirects")
        if self._root_identity() != self.identity:
            raise OSError("Project root replaced")
        return candidate

    @contextmanager
    def open_file(self, candidate: Path) -> Iterator[IO[bytes]]:
        with _directory(candidate.parent, self) as directory:
            if sys.platform == "win32":
                with (
                    _windows_handle(candidate, directory=False) as handle,
                    os.fdopen(_read_fd(handle), "rb") as stream,
                ):
                    self._check(candidate, stream.fileno())
                    yield stream
                return
            assert directory is not None
            # O_PATH never opens a device, FIFO, or socket for I/O. Reopen only
            # the pinned regular inode through procfs for the one content read.
            pinned = os.open(candidate.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
            try:
                if not stat.S_ISREG(os.fstat(pinned).st_mode):
                    raise OSError("Expected a regular file")
                _descriptor_path(pinned, candidate)
                with open(f"/proc/self/fd/{pinned}", "rb") as stream:
                    self._check(candidate, stream.fileno())
                    yield stream
                    self._check(candidate, stream.fileno())
            finally:
                os.close(pinned)

    def _check(self, candidate: Path, fd: int) -> None:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("Expected a regular file with one name")
        if os.name != "nt":
            _descriptor_path(fd, candidate)

    @contextmanager
    def entries(self, candidate: Path) -> Iterator[Iterator[os.DirEntry[str]]]:
        with _directory(candidate, self) as fd:
            if fd is not None:
                _descriptor_path(fd, candidate)
            with os.scandir(fd if fd is not None else candidate) as entries:
                yield entries
            if fd is not None:
                _descriptor_path(fd, candidate)
