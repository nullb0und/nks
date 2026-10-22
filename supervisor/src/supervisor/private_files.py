"""Private host directories and exclusive credential-file creation."""

import csv
import ctypes
import os
import subprocess
import sys
from functools import cache
from pathlib import Path


@cache
def _user_sid() -> str:
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        check=True,
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    sid = next(csv.reader(result.stdout.splitlines()))[1]
    if not sid.startswith("S-1-"):
        raise OSError("Cannot determine current user's SID")
    return sid


def private_directory(path: Path) -> None:
    if path.is_symlink():
        raise OSError("Private directory must not be a symlink")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if sys.platform == "win32":
        # Replace the DACL atomically, including any pre-existing explicit ACEs.
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        descriptor = ctypes.c_void_p()
        convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        convert.restype = ctypes.c_int
        if not convert(f"D:P(A;OICI;FA;;;{_user_sid()})", 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            apply = advapi.SetFileSecurityW
            apply.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p]
            apply.restype = ctypes.c_int
            if not apply(str(path), 0x80000004, descriptor):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.LocalFree.argtypes = [ctypes.c_void_p]
            kernel.LocalFree.restype = ctypes.c_void_p
            kernel.LocalFree(descriptor)
    else:
        path.chmod(0o700)


def private_file(path: Path, data: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(data)
