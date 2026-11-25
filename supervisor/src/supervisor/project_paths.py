"""Open project files without following filesystem redirects."""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from typing import IO
from uuid import uuid4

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
    _security = ctypes.WinDLL("advapi32", use_last_error=True)
    _get_security = _security.GetKernelObjectSecurity
    _get_security.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    _get_security.restype = wintypes.BOOL
    _set_security = _security.SetFileSecurityW
    _set_security.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID)
    _set_security.restype = wintypes.BOOL
    _DACL = 4

    def _windows_acl(fd: int) -> bytes:
        handle = msvcrt.get_osfhandle(fd)
        needed = wintypes.DWORD()
        _get_security(handle, _DACL, None, 0, ctypes.byref(needed))
        if not 0 < needed.value <= 128 * 1024:
            raise OSError("Invalid project file ACL")
        buffer = ctypes.create_string_buffer(needed.value)
        if not _get_security(handle, _DACL, buffer, len(buffer), ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer.raw

    def _set_windows_acl(path: Path, acl: bytes) -> None:
        # A self-relative descriptor stores its control flags in bytes 2–3.
        protected = bool(int.from_bytes(acl[2:4], "little") & 0x1000)
        inheritance = 0x80000000 if protected else 0x20000000
        buffer = ctypes.create_string_buffer(acl)
        if not _set_security("\\\\?\\" + str(path), _DACL | inheritance, buffer):
            raise ctypes.WinError(ctypes.get_last_error())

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
            raise ctypes.WinError(ctypes.get_last_error())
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


class ProjectConflict(ValueError):
    pass


class ProjectLocked(OSError):
    pass


@dataclass(frozen=True)
class ProjectFile:
    data: bytes
    sha256: str
    info: os.stat_result
    windows_acl: bytes | None = None


def _file_version(info: os.stat_result) -> tuple[int, ...]:
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)


def _retry_locked[T](operation: Callable[[], T], deadline: float) -> T:
    until = min(deadline, monotonic() + 0.35)
    while True:
        try:
            return operation()
        except OSError as error:
            if sys.platform != "win32" or getattr(error, "winerror", None) not in {5, 32, 33}:
                raise
            if monotonic() + 0.05 >= until:
                raise ProjectLocked("Project file is locked") from None
            sleep(0.05)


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

    def snapshot(self, candidate: Path, limit: int, deadline: float) -> ProjectFile | None:
        """Read one stable file or confirm a missing leaf under a real directory."""
        if candidate == self.path or not candidate.is_relative_to(self.path):
            raise ValueError("Invalid project target")

        def read() -> ProjectFile | None:
            self.resolve(candidate.parent.relative_to(self.path).parts)
            try:
                candidate.lstat()
            except FileNotFoundError:
                return None
            self.resolve(candidate.relative_to(self.path).parts)
            with self.open_file(candidate) as stream:
                info = os.fstat(stream.fileno())
                named = candidate.lstat()
                if _identity(named) != _identity(info):
                    raise ProjectConflict("Project file changed while opening")
                if info.st_size > limit:
                    raise ValueError("Project file exceeds limit")
                data = stream.read(info.st_size + 1)
                if len(data) != info.st_size or _file_version(os.fstat(stream.fileno())) != (
                    _file_version(info)
                ):
                    raise ProjectConflict("Project file changed while reading")
                acl = None
                if sys.platform == "win32":
                    acl = _windows_acl(stream.fileno())
            return ProjectFile(data, sha256(data).hexdigest(), named, acl)

        return _retry_locked(read, deadline)

    def replace_file(
        self,
        candidate: Path,
        previous: ProjectFile | None,
        data: bytes | None,
        mode: int,
        windows_acl: bytes | None,
        deadline: float,
        active: Callable[[], bool],
    ) -> None:
        """Publish a complete file, or remove a file with an existing durable backup."""
        temp_name = f".saw-write-{uuid4().hex}.tmp"
        with _directory(candidate.parent, self) as directory:
            target = candidate if directory is None else Path(candidate.name)
            temporary = candidate.with_name(temp_name) if directory is None else Path(temp_name)
            staged = False
            try:
                if data is not None:
                    fd = os.open(
                        temporary,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                        0o600,
                        dir_fd=directory,
                    )
                    staged = True
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(data)
                        stream.flush()
                        if sys.platform != "win32":
                            os.fchmod(stream.fileno(), mode)
                        else:
                            os.chmod(temporary, mode)
                            if windows_acl is not None:
                                _set_windows_acl(temporary, windows_acl)
                        os.fsync(stream.fileno())

                def publish() -> None:
                    if monotonic() >= deadline or not active():
                        raise TimeoutError
                    if directory is not None:
                        _descriptor_path(directory, candidate.parent)
                    try:
                        current = os.stat(target, dir_fd=directory, follow_symlinks=False)
                    except FileNotFoundError:
                        current = None
                    if previous is None:
                        if current is not None:
                            raise ProjectConflict("Target already exists")
                        try:
                            if directory is None:
                                os.rename(temporary, target)  # Windows refuses an existing target.
                            else:
                                os.link(
                                    temporary,
                                    target,
                                    src_dir_fd=directory,
                                    dst_dir_fd=directory,
                                    follow_symlinks=False,
                                )
                        except FileExistsError:
                            raise ProjectConflict("Target already exists") from None
                    else:
                        if current is None or _file_version(current) != _file_version(
                            previous.info
                        ):
                            raise ProjectConflict("Target changed")
                        if (
                            current.st_nlink != 1
                            or not stat.S_ISREG(current.st_mode)
                            or getattr(current, "st_file_attributes", 0)
                            & stat.FILE_ATTRIBUTE_REPARSE_POINT
                        ):
                            raise ProjectConflict("Target type changed")
                        if data is None:
                            os.unlink(target, dir_fd=directory)
                        else:
                            os.replace(
                                temporary, target, src_dir_fd=directory, dst_dir_fd=directory
                            )

                _retry_locked(publish, deadline)
                if directory is not None:
                    os.fsync(directory)
            finally:
                if staged:
                    with suppress(FileNotFoundError):
                        os.unlink(temporary, dir_fd=directory)
