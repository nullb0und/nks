"""Package a native MCPB launcher and stage the Tauri resource config."""

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "infra" / "claude-extension"
TAURI = ROOT / "ui" / "src-tauri"
TOOL = "@anthropic-ai/mcpb@2.1.2"


async def check_bridge(bundle: Path, entry_point: str, bridge: Path) -> None:
    """Verify the packaged launcher starts the same sidecar the installer ships."""
    with tempfile.TemporaryDirectory(prefix="saw-mcpb-test-") as temporary:
        directory = Path(temporary)
        name = "supervisor.exe" if os.name == "nt" else "supervisor"
        installed = directory / name
        launcher = directory / Path(entry_point).name
        shutil.copy2(bridge, installed)
        with ZipFile(bundle) as archive:
            launcher.write_bytes(archive.read(entry_point))
        launcher.chmod(0o700)
        process = StdioServerParameters(
            command=str(launcher),
            args=["mcp", str(installed)],
            env={"SAW_EXTENSION_STATE_DIR": str(directory / "state")},
        )
        async with (
            asyncio.timeout(30),
            stdio_client(process) as (incoming, outgoing),
            ClientSession(incoming, outgoing) as session,
        ):
            await session.initialize()
            tools = await session.list_tools()
            if "session_info" not in {tool.name for tool in tools.tools}:
                raise RuntimeError("The packaged launcher did not start the SAW bridge")
        print("Packaged launcher verified over stdio.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=TAURI / "target" / "mcpb")
    parser.add_argument(
        "--verify", action="store_true", help="Start the built sidecar from the MCPB"
    )
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if sys.platform not in {"linux", "win32"}:
        parser.error("Build MCPB on Windows or Linux.")
    npx = shutil.which("npx.cmd" if os.name == "nt" else "npx")
    if not npx:
        parser.error("Node.js and npx are required.")
    os_name = "windows" if os.name == "nt" else "linux"
    triple = subprocess.run(
        ["rustc", "--print", "host-tuple"], text=True, capture_output=True, check=True
    ).stdout.strip()
    arch = triple.split("-", 1)[0]
    output.mkdir(parents=True, exist_ok=True)
    bundle = output / f"saw-claude-{os_name}-{arch}.mcpb"
    filename = "sa-supervisor.exe" if os.name == "nt" else "sa-supervisor"
    config = json.loads((TAURI / "tauri.conf.json").read_text(encoding="utf-8"))
    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    manifest["version"] = config["version"]
    manifest["compatibility"]["platforms"] = [sys.platform]
    manifest["server"]["entry_point"] = f"server/{filename}"
    manifest["server"]["mcp_config"]["command"] = f"${{__dirname}}/server/{filename}"

    with tempfile.TemporaryDirectory(prefix="saw-mcpb-") as staging:
        directory = Path(staging) / "bundle"
        (directory / "server").mkdir(parents=True)
        # MSVC may emit a PDB next to the executable. Pack only the launcher.
        executable = Path(staging) / filename
        subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "-C",
                "opt-level=s",
                "-C",
                "strip=symbols",
                str(SOURCE / "launcher.rs"),
                "-o",
                str(executable),
            ],
            check=True,
        )
        shutil.copy2(executable, directory / manifest["server"]["entry_point"])
        (directory / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        subprocess.run([npx, "--yes", TOOL, "pack", str(directory), str(bundle)], check=True)

    with ZipFile(bundle) as archive:
        required = {"manifest.json", manifest["server"]["entry_point"]}
        if set(archive.namelist()) != required:
            raise RuntimeError("MCPB must contain only its manifest and native launcher")
        if (
            os.name != "nt"
            and not archive.getinfo(manifest["server"]["entry_point"]).external_attr >> 16 & 0o111
        ):
            raise RuntimeError("MCPB launcher lost its executable permission")

    if args.verify:
        suffix = ".exe" if os.name == "nt" else ""
        bridge = TAURI / "binaries" / f"supervisor-{triple}{suffix}"
        asyncio.run(check_bridge(bundle, manifest["server"]["entry_point"], bridge))

    if output == TAURI / "target" / "mcpb":
        overlay = {
            "bundle": {"resources": {f"target/mcpb/{bundle.name}": f"extensions/{bundle.name}"}}
        }
        (output / "tauri.conf.json").write_text(json.dumps(overlay, indent=2), encoding="utf-8")
    print(bundle)


if __name__ == "__main__":
    main()
