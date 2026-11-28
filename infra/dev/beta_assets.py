"""Publish and stage the digest-pinned inputs for a SAW beta installer."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

import yaml
from build_sa_egress import build as build_egress

ROOT = Path(__file__).resolve().parents[2]
TAURI = ROOT / "ui" / "src-tauri"
CATALOG = ROOT / "infra" / "docker" / "catalog.yaml"
DIGEST = r"sha256:[0-9a-f]{64}"
EXTENSIONS = ("saw-claude-linux-x86_64.mcpb", "saw-claude-windows-x86_64.mcpb")


def desktop_version() -> str:
    version = json.loads((TAURI / "tauri.conf.json").read_text(encoding="utf-8"))["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Beta installer version must be X.Y.Z in tauri.conf.json")
    return version


def push_image(tag: str) -> str:
    output = subprocess.check_output(["docker", "push", tag], text=True)
    match = re.search(rf"\bdigest: ({DIGEST})\b", output)
    if match is None:
        raise RuntimeError(f"No published digest found for {tag}")
    return f"{tag.rsplit(':', 1)[0]}@{match.group(1)}"


def publish_images(repository: str, output: Path) -> None:
    repository = repository.lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*", repository):
        raise ValueError("Expected a GitHub owner/repository")
    registry = f"ghcr.io/{repository}"
    source = f"org.opencontainers.image.source=https://github.com/{repository}"
    version = desktop_version()
    catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    references = []
    for image in catalog["images"]:
        tag = f"{registry}/{image['id']}:{version}"
        dockerfile = CATALOG.parent / image["dockerfile"]
        subprocess.run(
            [
                "docker",
                "build",
                "--platform",
                "linux/amd64",
                "--label",
                source,
                "--tag",
                tag,
                "--file",
                str(dockerfile),
                str(dockerfile.parent),
            ],
            check=True,
        )
        image["image"] = push_image(tag)
        references.append(image["image"])

    egress_tag = f"{registry}/sa-egress:{version}"
    egress_id = build_egress(egress_tag, None, labels=(source,))
    egress_image = push_image(egress_tag)
    references.append(egress_image)

    # A new GHCR package is private by default. An unauthenticated lookup
    # prevents a fresh install from depending on the release runner's login.
    with tempfile.TemporaryDirectory(prefix="sa-beta-anonymous-") as docker_config:
        for reference in references:
            try:
                subprocess.run(
                    ["docker", "manifest", "inspect", reference],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    env={**os.environ, "DOCKER_CONFIG": docker_config},
                )
            except subprocess.CalledProcessError:
                raise RuntimeError(
                    f"{reference} must be publicly readable before publishing installers. "
                    "Check its GitHub package visibility and rerun this workflow."
                ) from None

    output.mkdir(parents=True, exist_ok=True)
    (output / "catalog.yaml").write_text(yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8")
    metadata = {"version": version, "egress_image": egress_image, "egress_image_id": egress_id}
    (output / "beta-release.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")


def stage_installer(inputs: Path) -> None:
    staging = TAURI / "target" / "beta"
    staging.mkdir(parents=True, exist_ok=True)
    resources: dict[str, str] = {}

    def include(source: Path, target: str, *, executable: bool = False) -> None:
        path = staging / target
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, path)
        if executable:
            path.chmod(0o755)
        resources[path.relative_to(TAURI).as_posix()] = target

    version = desktop_version()
    linux = inputs / "linux"
    release = linux / "beta-release.json"
    if json.loads(release.read_text(encoding="utf-8"))["version"] != version:
        raise ValueError("The installer and release inputs must have the same version")
    include(release, "beta-release.json")
    include(linux / "agent", "runtime/agent", executable=True)
    for platform, filename in zip(("linux", "windows"), EXTENSIONS, strict=True):
        package = inputs / platform / "extensions" / filename
        with ZipFile(package) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        if manifest["version"] != version:
            raise ValueError(f"{filename} does not match the installer version")
        expected = "win32" if platform == "windows" else "linux"
        if manifest["compatibility"]["platforms"] != [expected]:
            raise ValueError(f"{filename} is missing its expected platform")
        include(package, f"extensions/{filename}")

    cli = staging / "sa-supervisor"
    cli.write_text('#!/bin/sh\nexec /usr/bin/supervisor "$@"\n', encoding="utf-8", newline="\n")
    cli.chmod(0o755)
    config = {
        "productName": "Sandboxed Agent Workbench",
        "mainBinaryName": "saw",
        "app": {
            "windows": [
                {
                    "title": "Sandboxed Agent Workbench",
                    "width": 960,
                    "height": 720,
                }
            ]
        },
        "bundle": {
            "resources": resources,
            "linux": {
                "deb": {"files": {"/usr/bin/sa-supervisor": cli.relative_to(TAURI).as_posix()}}
            },
        },
    }
    (staging / "tauri.conf.json").write_text(json.dumps(config, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version")
    images = commands.add_parser("images")
    images.add_argument("repository")
    images.add_argument("output", type=Path)
    stage = commands.add_parser("stage")
    stage.add_argument("inputs", type=Path)
    args = parser.parse_args()
    if args.command == "version":
        print(desktop_version())
    elif args.command == "images":
        publish_images(args.repository, args.output)
    else:
        stage_installer(args.inputs)


if __name__ == "__main__":
    main()
