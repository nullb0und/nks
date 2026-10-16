"""Build a native one-file sidecar; deliberately reject cross-compilation."""

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def target_triple():
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}[
        platform.machine().lower()
    ]
    suffix = {"Windows": "pc-windows-msvc", "Linux": "unknown-linux-gnu"}[platform.system()]
    return f"{arch}-{suffix}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=["pyinstaller", "nuitka"], default="pyinstaller")
    args = parser.parse_args()
    triple = target_triple()
    extension = ".exe" if sys.platform == "win32" else ""
    name = f"supervisor-{triple}"
    work = HERE / "build" / args.backend
    dist = HERE / "dist" / args.backend
    dist.mkdir(parents=True, exist_ok=True)
    if args.backend == "pyinstaller":
        command = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onefile",
            "--console",
            "--noupx",
            "--name",
            name,
            "--distpath",
            str(dist),
            "--workpath",
            str(work),
            "--specpath",
            str(work),
            "--collect-submodules",
            "uvicorn",
            "--collect-submodules",
            "websockets",
            str(HERE / "stub.py"),
        ]
    else:
        command = [
            sys.executable,
            "-m",
            "nuitka",
            "--mode=onefile",
            "--assume-yes-for-downloads",
            "--include-package=uvicorn",
            "--include-package=websockets",
            f"--output-dir={dist}",
            f"--output-filename={name}{extension}",
            str(HERE / "stub.py"),
        ]
    subprocess.run(command, check=True, cwd=HERE)
    destination = ROOT / "ui" / "src-tauri" / "binaries" / f"{name}{extension}"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(dist / f"{name}{extension}", destination)
    print(f"Sidecar: {destination} ({destination.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
