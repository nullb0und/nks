"""Verify the release artifact is a static x86-64 ELF smaller than 15 MB."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path


def check(path: Path) -> dict[str, str | int]:
    data = path.read_bytes()
    if not (data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00"):
        raise ValueError("Expected a little-endian x86-64 ELF")
    if len(data) >= 15_000_000:
        raise ValueError("Runtime must stay below 15,000,000 bytes")
    outputs: dict[str, str] = {}
    for name, args in {
        "ldd": ["ldd", str(path)],
        "headers": ["readelf", "-l", str(path)],
        "dynamic": ["readelf", "-d", str(path)],
    }.items():
        result = subprocess.run(args, capture_output=True, text=True, check=False, timeout=10)
        outputs[name] = result.stdout + result.stderr
        if name != "ldd" and result.returncode != 0:
            raise ValueError(f"{name} inspection failed")
    if not any(
        text in outputs["ldd"] for text in ("not a dynamic executable", "statically linked")
    ):
        raise ValueError("ldd did not identify a static executable")
    if "INTERP" in outputs["headers"] or "(NEEDED)" in outputs["dynamic"]:
        raise ValueError("Runtime requires a dynamic loader or shared library")
    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "ldd": outputs["ldd"].strip(),
        "target": "x86_64-unknown-linux-musl",
    }


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
