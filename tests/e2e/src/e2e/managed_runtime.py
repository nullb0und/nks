"""Real supervisor + production DockerManager integration rig (no harness launch)."""

import asyncio
import shutil
import socket
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID

import docker
import httpx2
import uvicorn
from supervisor.app import create_app
from supervisor.docker_mgr import DockerFailure, DockerManager, RuntimeLaunch
from supervisor.executor import Executor
from supervisor.model_proxy import ModelProxy
from supervisor.policy import PolicySet

from e2e.runtime_fixture import AUTH, wait_stats


@dataclass
class ManagedRuntime:
    client: httpx2.Client
    manager: DockerManager
    docker: Any
    executor: Executor
    loop: asyncio.AbstractEventLoop
    ids: list[str] = field(default_factory=list)
    volume_names: list[str] = field(default_factory=list)

    def create(self, image_id: str, **options: Any) -> tuple[str, str, str]:
        response = self.client.post(
            "/sessions", headers=AUTH, json={"image_id": image_id, "fresh": False, **options}
        )
        assert response.status_code == 201, response.text
        session = response.json()
        base = f"/sessions/{session['id']}"
        container_id = self.client.get(base + "/container", headers=AUTH).json()["id"]
        self.ids.append(container_id)
        self.volume_names.append("sa-workspace-" + session["id"])
        return base, container_id, session["runtime_token"]

    def start(self, base: str) -> float:
        began = time.monotonic()
        assert self.client.post(base + "/start", headers=AUTH).status_code == 200
        wait_stats(self.client, base, 1)
        return time.monotonic() - began

    def approved(self, base: str, kind: str, **arguments: Any) -> Future[dict[str, Any]]:
        session = UUID(base.rsplit("/", 1)[1])
        return asyncio.run_coroutine_threadsafe(
            self.executor.approved(session, kind, arguments), self.loop
        )


@contextmanager
def managed_server(
    binary: Path,
    directory: Path,
    docker_client: Any,
    *,
    model_proxy: ModelProxy | None = None,
    executor: bool = False,
    policy: PolicySet | None = None,
    mcp_token: str | None = None,
) -> Iterator[ManagedRuntime]:
    runtime_dir = directory / "runtime"
    runtime_dir.mkdir()
    shutil.copyfile(binary, runtime_dir / "agent")
    (runtime_dir / "agent").chmod(0o755)
    manager = DockerManager(directory / "state", client=docker_client)
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listeners = [listener]
        channel_socket = None
        if sys.platform != "win32":
            channel_socket = directory / "channel.sock"
            unix = stack.enter_context(
                socket.socket(socket.AddressFamily["AF_UNIX"], socket.SOCK_STREAM)
            )
            unix.bind(str(channel_socket))
            channel_socket.chmod(0o666)
            stack.callback(channel_socket.unlink, missing_ok=True)
            listeners.append(unix)
        launch = RuntimeLaunch(
            runtime_dir,
            f"ws://host.docker.internal:{port}",
            channel_socket=channel_socket,
            network="none" if channel_socket else "bridge",
            executor=executor,
        )
        app = create_app(
            "native-integration",
            runtime_mock=model_proxy is None,
            model_proxy=model_proxy,
            docker_manager=manager,
            runtime_launch=launch,
            audit_root=directory / "audit",
            policy=policy,
            mcp_token=mcp_token,
        )
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        loop = asyncio.new_event_loop()
        thread = threading.Thread(
            target=lambda: loop.run_until_complete(server.serve(sockets=listeners)), daemon=True
        )
        thread.start()
        deadline = time.monotonic() + 5
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started, "Managed supervisor did not start"
        with httpx2.Client(base_url=f"http://127.0.0.1:{port}", timeout=120) as client:
            rig = ManagedRuntime(client, manager, docker_client, app.state.executor, loop)
            try:
                yield rig
            finally:
                for container_id in rig.ids:
                    with suppress(DockerFailure):
                        manager.remove(container_id, force=True)
                for name in rig.volume_names:
                    with suppress(docker.errors.NotFound):
                        volume = docker_client.volumes.get(name)
                        labels = volume.attrs.get("Labels") or {}
                        if labels.get("sa.managed") == "1" and name == "sa-workspace-" + labels.get(
                            "sa.session", ""
                        ):
                            volume.remove()
                server.should_exit = True
                thread.join(timeout=15)
                assert not thread.is_alive(), "Managed supervisor did not stop"
                loop.close()
