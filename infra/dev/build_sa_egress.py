"""Build the local SA egress image and print its immutable image ID to stdout."""

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "infra/docker/sa-egress/Dockerfile"
WHEEL_VERSION = "16.1.1"
WHEEL_NAME = f"websockets-{WHEEL_VERSION}-py3-none-any.whl"
DEFAULT_TAG = "sa-egress:1.0.0"


def locked_wheel() -> tuple[str, str]:
    with (ROOT / "uv.lock").open("rb") as file:
        lock = tomllib.load(file)
    for package in lock["package"]:
        if package["name"] == "websockets" and package["version"] == WHEEL_VERSION:
            for wheel in package["wheels"]:
                url = wheel["url"]
                if urlsplit(url).path.endswith("/" + WHEEL_NAME):
                    return str(url), str(wheel["hash"])
    raise ValueError(f"Locked wheel not found for {WHEEL_NAME}")


def stage_context(directory: Path, supplied_wheel: Path | None) -> None:
    url, digest = locked_wheel()
    if supplied_wheel is None:
        with urlopen(url, timeout=30) as response:
            contents = response.read(1_000_001)
    else:
        with supplied_wheel.open("rb") as file:
            contents = file.read(1_000_001)
    if digest != "sha256:" + hashlib.sha256(contents).hexdigest():
        raise ValueError(f"SHA-256 mismatch for {WHEEL_NAME}")
    (directory / WHEEL_NAME).write_bytes(contents)
    package = directory / "egress"
    package.mkdir()
    for source in sorted((ROOT / "egress").glob("*.py")):
        shutil.copy2(source, package / source.name)
    shutil.copy2(DOCKERFILE, directory / "Dockerfile")


def build(tag: str, wheel: Path | None, *, labels: tuple[str, ...] = ()) -> str:
    with tempfile.TemporaryDirectory(prefix="sa-egress-build-") as temporary:
        root = Path(temporary)
        context = root / "context"
        context.mkdir()
        stage_context(context, wheel)
        command = ["docker", "build", "--tag", tag]
        for label in labels:
            command.extend(("--label", label))
        subprocess.run(
            [*command, str(context)],
            stdout=sys.stderr,
            check=True,
        )
        image_id = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
            text=True,
        ).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError(f"Docker did not report a valid image ID for {tag!r}")
    return image_id


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=DEFAULT_TAG)
    parser.add_argument("--wheel", type=Path, help="Use a local copy of the locked wheel")
    args = parser.parse_args()
    try:
        print(build(args.tag, args.wheel))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"sa-egress build: {error}\n")


if __name__ == "__main__":
    main()
