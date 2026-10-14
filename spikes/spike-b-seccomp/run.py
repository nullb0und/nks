"""Spike B runner and fake host supervisor; Python 3.12+, standard library only.

Run from Windows, WSL2, or native Linux. Only disposable, uniquely named
containers created by this invocation are removed. No production imports.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
BINARY = "/spike/spike-b"
SCENARIOS = (
    "baseline",
    "split",
    "remote",
    "full-drop",
    "no-ptrace",
    "addfd-separate",
    "listener-loss",
    "sentinel-death",
    "supervisor-timeout",
    "supervisor-disconnect",
    "supervisor-malformed",
    "bad-token",
)


def docker(*args: str, timeout: float = 30, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and result.returncode:
        # Never include docker-create arguments: they contain the session token.
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


class Supervisor(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, bind: str) -> None:
        super().__init__((bind, 0), Handler)
        self.sessions: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.connection.settimeout(30)
        while True:
            raw = self.rfile.readline(16385)
            if not raw:
                return
            if len(raw) > 16384 or not raw.endswith(b"\n"):
                return
            try:
                event = json.loads(raw)
                token = event.pop("token", "")
                if not isinstance(token, str):
                    return
                server: Supervisor = self.server  # type: ignore[assignment]
                with server.lock:
                    session = next(
                        (
                            value
                            for key, value in server.sessions.items()
                            if hmac.compare_digest(key, token)
                        ),
                        None,
                    )
                    if session is None:
                        return
                syscall = event.get("syscall")
                path = event.get("path")
                allow = (
                    (syscall == "execve" and path in {BINARY, "/bin/true", "/usr/bin/python3"})
                    or syscall == "getppid"
                    or (syscall == "connect" and event.get("destination") == "127.0.0.1:43189")
                    or (
                        syscall in {"open", "openat", "creat"}
                        and path
                        in {
                            "/tmp/spike-b/allowed.txt",
                            "/tmp/spike-b/created.txt",
                            "/tmp/spike-b/read-create.txt",
                            "/tmp/spike-b/race-allowed.txt",
                            "/tmp/spike-b/symlink.txt",
                            "/tmp/spike-b/cancelled.txt",
                        }
                    )
                )
                with server.lock:
                    session["events"].append({**event, "ts": utc_now(), "allow": allow})
                scenario = session["scenario"]
                if syscall != "execve":
                    if scenario == "supervisor-disconnect":
                        return
                    if scenario == "supervisor-timeout":
                        time.sleep(0.4)
                    if scenario == "supervisor-malformed":
                        self.wfile.write(b'{"id":"wrong","allow":true}\n')
                        self.wfile.flush()
                        return
                # Deterministic fixtures hold the syscall while another tracee
                # thread mutates memory, or while its process is killed.
                if path in {"/tmp/spike-b/race-allowed.txt", "/tmp/spike-b/cancelled.txt"}:
                    time.sleep(0.2)
                self.wfile.write((json.dumps({"id": event["id"], "allow": allow}) + "\n").encode())
                self.wfile.flush()
            except (OSError, ValueError, KeyError, TypeError):
                return


def parse_records(text: str) -> list[dict[str, Any]]:
    records = []
    for line in text.splitlines():
        with contextlib.suppress(ValueError):
            record = json.loads(line)
            if isinstance(record, dict):
                records.append(record)
    return records


def validate(
    scenario: str,
    code: int,
    records: list[dict[str, Any]],
    host_events: list[dict[str, Any]],
    hardening: dict[str, Any],
) -> list[str]:
    failures: list[str] = []

    def require(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    require(hardening["read_only"] and "ALL" in hardening["cap_drop"], "hardening flags missing")
    require(
        any(value.startswith("no-new-privileges") for value in hardening["security_opt"]),
        "no-new-privileges missing",
    )
    require(
        not hardening["privileged"] and not hardening["pid_mode"], "container isolation relaxed"
    )
    require(
        all(mount["RW"] is False for mount in hardening["mounts"]), "host bind mount is writable"
    )
    checks = [record for record in records if record.get("kind") == "check"]
    summary = next((r for r in records if r.get("kind") == "probe_summary"), None)
    ready = next((r for r in records if r.get("kind") == "sentinel_ready"), None)
    notifications = [r for r in records if r.get("kind") == "notification"]
    faults = [r for r in records if r.get("kind") == "fault"]
    if scenario in {"split", "full-drop", "addfd-separate", "listener-loss"}:
        for record in checks:
            require(record.get("pass") is True, f"probe failed: {record.get('name')}")
    if scenario == "baseline":
        require(code == 0 and any(r.get("kind") == "benchmark" for r in records), "baseline failed")
        return failures
    require(ready is not None and ready["pid"] == 1, "sentinel is not PID 1")
    if scenario in {"split", "full-drop", "addfd-separate"}:
        require(
            code == 0 and summary is not None and summary["failed"] == 0,
            "workload did not complete",
        )
        required = {
            "agent_hardening",
            "credential_and_fd_handoff",
            "sentinel_uid_separation",
            "openat_addfd",
            "legacy_open_addfd",
            "creat_addfd",
            "readonly_create_is_intercepted",
            "write_open_denied",
            "readonly_truncate_is_intercepted",
            "symlink_broker_denied",
            "invalid_pointer_fails_closed",
            "exec_allow_in_forked_descendant",
            "exec_deny_in_forked_descendant",
            "dynamic_python_workload",
            "connect_allow",
            "connect_deny",
            "unlink_deny",
            "unlinkat_deny",
            "rename_deny",
            "renameat_deny",
            "renameat2_deny",
            "mount_deny",
            "ptrace_deny",
            "bpf_deny",
            "openat2_deny",
            "execveat_deny",
            "io_uring_deny",
            "filter_replacement_denied",
            "prctl_filter_replacement_denied",
            "copied_path_addfd_survives_mutation",
            "cancelled_notification_no_create",
        }
        require(required <= {r["name"] for r in checks}, "workload checks are missing")
        names = {event["syscall"] for event in host_events}
        require(
            {
                "execve",
                "connect",
                "open",
                "openat",
                "creat",
                "unlink",
                "unlinkat",
                "rename",
                "renameat",
                "renameat2",
            }
            <= names,
            "required notifications never reached the host",
        )
        require(
            any(
                r.get("outcome") == "stale" and r.get("path", "").endswith("/cancelled.txt")
                for r in notifications
            ),
            "cancelled syscall was not invalidated",
        )
        require(any(r.get("outcome") == "addfd" for r in notifications), "no fd was injected")
        require(
            not any(
                r.get("outcome") == "continue" and r.get("syscall") in {"open", "openat", "creat"}
                for r in notifications
            ),
            "a write-open used CONTINUE",
        )
    elif scenario == "remote":
        require(
            code == 0 and any(r.get("kind") == "benchmark" for r in records),
            "remote benchmark failed",
        )
        require(
            any(event["syscall"] == "getppid" for event in host_events),
            "benchmark did not use host rules",
        )
    elif scenario == "no-ptrace":
        require(code == 125 and not checks, "agent ran without cross-uid argument inspection")
        require(
            any(
                r.get("source") == "copy_error" and r.get("syscall") == "execve"
                for r in notifications
            ),
            "missing fail-closed argument read failure",
        )
    elif scenario == "listener-loss":
        require(
            code == 0
            and any(r.get("name") == "last_listener_closed" and r.get("pass") for r in checks),
            "last-listener loss did not yield ENOSYS",
        )
    elif scenario == "sentinel-death":
        require(
            code == 137
            and any(r.get("fault") == "sentinel-death" for r in faults)
            and summary is None
            and all(r.get("name") == "last_listener_closed" and r.get("pass") for r in checks),
            "sentinel death did not terminate the container",
        )
    else:
        require(
            code == 124 and any(r.get("fault") == "supervisor_unavailable" for r in faults),
            "supervisor failure did not stop the session",
        )
        require(summary is None, "agent continued after supervisor failure")
    return failures


def run_case(
    server: Supervisor,
    image: str,
    scenario: str,
    host: str,
    desktop: bool,
    artifact: Path,
    iterations: int,
) -> dict[str, Any]:
    name = f"spike-b-{secrets.token_hex(6)}"
    token = secrets.token_urlsafe(32)
    session: dict[str, Any] = {"scenario": scenario, "events": []}
    with server.lock:
        server.sessions[token] = session
    user = "10001:10001" if scenario in {"baseline", "full-drop"} else "0:0"
    caps = [] if user != "0:0" else ["SETUID", "SETGID", "KILL"]
    if user == "0:0" and scenario != "no-ptrace":
        caps.append("SYS_PTRACE")
    command = [
        "create",
        "--name",
        name,
        "--label",
        "sa.spike=b",
        "--user",
        user,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m,mode=1777",
        "--pids-limit",
        "64",
        "--memory",
        "256m",
        "--cpus",
        "1",
        "--mount",
        f"type=bind,source={artifact},target=/spike,readonly",
        "--entrypoint",
        BINARY,
    ]
    for cap in caps:
        command += ["--cap-add", cap]
    if scenario == "baseline":
        command += ["--network", "none", image, "--probe", "baseline", str(iterations)]
    else:
        if not desktop:
            command += ["--add-host", "host.docker.internal:host-gateway"]
        command += [
            "-e",
            f"SPIKE_SUPERVISOR={host}:{server.server_address[1]}",
            "-e",
            f"SESSION_TOKEN={'deliberately-invalid' if scenario == 'bad-token' else token}",
            image,
        ]
        mode = {
            "split": "suite",
            "full-drop": "suite",
            "no-ptrace": "suite",
            "remote": "benchmark",
            "bad-token": "suite",
        }.get(scenario, scenario)
        command += [mode, "remote" if scenario == "remote" else "cached", str(iterations)]
    created = False
    try:
        docker(*command)
        created = True
        inspection = json.loads(docker("inspect", name).stdout)[0]
        config = inspection["HostConfig"]
        hardening = {
            "user": inspection["Config"]["User"],
            "cap_drop": config["CapDrop"] or [],
            "cap_add": config["CapAdd"] or [],
            "security_opt": config["SecurityOpt"] or [],
            "read_only": config["ReadonlyRootfs"],
            "privileged": config["Privileged"],
            "pid_mode": config["PidMode"],
            "pids_limit": config["PidsLimit"],
            "memory": config["Memory"],
            "nano_cpus": config["NanoCpus"],
            "tmpfs": config["Tmpfs"],
            "mounts": [
                {"Destination": m["Destination"], "RW": m["RW"]} for m in inspection["Mounts"]
            ],
        }
        started = time.monotonic()
        # Exit code comes from inspect (start --attach's return value is not
        # assumed to be the container status on every Docker CLI version).
        if scenario == "sentinel-death":
            docker("start", name)
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                output = docker("logs", name)
                if any(
                    record.get("fault") == "sentinel-death"
                    for record in parse_records(output.stdout)
                ):
                    # SIGKILL from the ancestor namespace really kills PID 1.
                    # Do this while the probe remains blocked in getppid.
                    docker("kill", "--signal", "KILL", name)
                    docker("wait", name)
                    output = docker("logs", name)
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("sentinel death marker was not observed")
        else:
            output = docker("start", "--attach", name, timeout=40, check=False)
        state = json.loads(docker("inspect", "--format", "{{json .State}}", name).stdout)
        if state["Running"]:
            raise RuntimeError("container remained running after attach returned")
        code = state["ExitCode"]
        records = parse_records(output.stdout) + parse_records(output.stderr)
        with server.lock:
            events = list(session["events"])
        failures = validate(scenario, code, records, events, hardening)
        require_error = state.get("Error") or (
            "container was OOM-killed" if state.get("OOMKilled") else ""
        )
        if require_error:
            failures.append(require_error)
        return {
            "image": image,
            "scenario": scenario,
            "pass": not failures,
            "failures": failures,
            "exit_code": code,
            "duration_s": round(time.monotonic() - started, 3),
            "hardening": hardening,
            "records": records,
            "host_events": events,
            "stdout": output.stdout,
            "stderr": output.stderr,
        }
    except (OSError, subprocess.TimeoutExpired, RuntimeError, ValueError) as error:
        return {"image": image, "scenario": scenario, "pass": False, "failures": [str(error)]}
    finally:
        if created:
            docker("rm", "--force", name, check=False)
        with server.lock:
            server.sessions.pop(token, None)


def build() -> None:
    print("Building one static musl binary...", flush=True)
    subprocess.run(
        [
            "docker",
            "buildx",
            "build",
            "--platform",
            "linux/amd64",
            "--target",
            "artifact",
            "--output",
            f"type=local,dest={HERE / 'artifacts'}",
            str(HERE),
        ],
        check=True,
    )


def report(result: dict[str, Any]) -> str:
    env = result["environment"]
    lines = [
        "# Spike B measured run",
        "",
        f"UTC: {result['ts']}",
        "",
        f"Docker: {env['ServerVersion']}; OS: {env['OperatingSystem']}; "
        f"kernel: {env['KernelVersion']}.",
        f"Static binary SHA-256: `{result['binary_sha256']}`.",
        "",
        "| Image | Scenario | Result | Exit |",
        "| --- | --- | --- | --- |",
    ]
    for case in result["cases"]:
        lines.append(
            f"| {case['image']} | {case['scenario']} | {'PASS' if case['pass'] else 'FAIL'} | "
            f"{case.get('exit_code', '—')} |"
        )
    lines += [
        "",
        "All timings are microseconds for the getppid syscall; one sample set per case.",
        "",
        "| Image | Policy path | Samples | Mean | p50 | p95 | p99 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in result["cases"]:
        for row in case.get("records", []):
            if row.get("kind") == "benchmark":
                lines.append(
                    f"| {case['image']} | {case['scenario']} | {row['iterations']} | "
                    f"{row['mean']:.2f} | {row['p50']:.2f} | {row['p95']:.2f} | {row['p99']:.2f} |"
                )
    for case in result["cases"]:
        if case["failures"]:
            lines += ["", f"Failures for {case['image']} / {case['scenario']}:", ""]
            lines += [f"- {failure}" for failure in case["failures"]]
    lines += [
        "",
        "Raw observations, supervisor events, and inspected hardening flags are in results.json.",
        "Native Linux and other machines must be measured separately; "
        "this report covers only the environment above.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true", help="reuse artifacts/spike-b")
    parser.add_argument("--images", nargs="+", default=["sa-test-ubuntu", "sa-test-alpine"])
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=list(SCENARIOS))
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument(
        "--bind", help="supervisor bind IP; default: loopback on Desktop, bridge on Linux"
    )
    parser.add_argument(
        "--host", default="host.docker.internal", help="host address as seen from the container"
    )
    parser.add_argument("--output", type=Path, default=HERE / "results")
    args = parser.parse_args()
    if not 30 <= args.iterations <= 10000:
        parser.error("--iterations must be between 30 and 10000")
    try:
        info = json.loads(docker("info", "--format", "{{json .}}").stdout)
        if info["OSType"] != "linux" or info["Architecture"] not in {"x86_64", "amd64"}:
            raise RuntimeError("Spike B requires a Linux x86-64 Docker engine")
        desktop = "docker desktop" in info["OperatingSystem"].lower()
        bind = args.bind
        if not bind:
            bind = (
                "127.0.0.1"
                if desktop
                else docker(
                    "network",
                    "inspect",
                    "bridge",
                    "--format",
                    "{{(index .IPAM.Config 0).Gateway}}",
                ).stdout.strip()
            )
        if not args.skip_build:
            build()
        artifact = (HERE / "artifacts").resolve()
        binary = artifact / "spike-b"
        if not binary.is_file():
            raise RuntimeError("artifacts/spike-b missing; run without --skip-build")
        if os.name != "nt":
            binary.chmod(0o755)
        for image in args.images:
            if docker("image", "inspect", image, check=False).returncode:
                if image not in {"sa-test-ubuntu", "sa-test-alpine"}:
                    raise RuntimeError(f"Image {image!r} is missing")
                subprocess.run(
                    ["docker", "build", "-t", image, str(REPO / "infra" / "images" / image)],
                    check=True,
                )
        print(
            f"Supervisor bind {bind}; guest address {args.host}; kernel {info['KernelVersion']}",
            flush=True,
        )
        with Supervisor(bind) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                cases = []
                for image in args.images:
                    for scenario in args.scenarios:
                        case = run_case(
                            server, image, scenario, args.host, desktop, artifact, args.iterations
                        )
                        cases.append(case)
                        print(
                            f"{'PASS' if case['pass'] else 'FAIL'} {image} / {scenario} "
                            f"(exit {case.get('exit_code', 'unavailable')})",
                            flush=True,
                        )
                        for failure in case["failures"]:
                            print(f"  {failure}", flush=True)
            finally:
                server.shutdown()
                thread.join(timeout=2)
        result = {
            "ts": utc_now(),
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "environment": {
                key: info[key]
                for key in ["ServerVersion", "OperatingSystem", "KernelVersion", "Architecture"]
            },
            "bind": bind,
            "guest_host": args.host,
            "iterations": args.iterations,
            "cases": cases,
        }
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "results.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
        (args.output / "REPORT.md").write_text(report(result), encoding="utf-8")
        passed = sum(case["pass"] for case in cases)
        print(
            f"{passed}/{len(cases)} scenarios passed. Report: {args.output / 'REPORT.md'}",
            flush=True,
        )
        return 0 if passed == len(cases) else 1
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as error:
        print(f"Spike B: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
