from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from supervisor.policy import PolicyEvent, PolicyHolder, PolicySnapshot, load_policy_file
from supervisor.policy.reload import ReloadService


def policy_text(*, allow: bool, rule_id: str = "allow-a") -> str:
    allow_section = (
        "allow:\n"
        f"  - id: {rule_id}\n"
        "    match: {kind: network, host: a.example, ports: [443], protocol: tcp}\n"
        if allow
        else "allow: []\n"
    )
    return (
        "version: 1\npreset: balanced\nhard_deny: []\n"
        + allow_section
        + "host_tools: {default: deny, allow: []}\ndefault: deny\n"
    )


def make_snapshot(path: Path) -> PolicySnapshot:
    result = load_policy_file(path)
    return PolicySnapshot(result.policy_set, result.policy_hash, path.stem, path.resolve())


class ChangeFeed:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[object] = asyncio.Queue()

    def factory(self, _directory: Path) -> AsyncIterator[object]:
        async def changes() -> AsyncIterator[object]:
            while True:
                yield await self.queue.get()

        return changes()

    async def send(self, path: Path, service: ReloadService, count: int) -> None:
        await self.queue.put({("modified", str(path))})
        await asyncio.wait_for(service.wait_for_attempts(count), timeout=5)


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_injected_changes_swap_once_and_skip_same_hash(tmp_path: Path) -> None:
    async def scenario() -> None:
        path = tmp_path / "active.yaml"
        path.write_text(policy_text(allow=True), encoding="utf-8")
        initial_result = load_policy_file(path, permitted_roots=("/",))
        holder = PolicyHolder(
            PolicySnapshot(
                initial_result.policy_set,
                initial_result.policy_hash,
                path.stem,
                path.resolve(),
            )
        )
        feed = ChangeFeed()

        class CountingHolder(PolicyHolder):
            def __init__(self, snapshot: PolicySnapshot) -> None:
                super().__init__(snapshot)
                self.swaps = 0

            def swap(self, new_snapshot: PolicySnapshot) -> None:
                self.swaps += 1
                super().swap(new_snapshot)

        counted = CountingHolder(holder.get())
        service = ReloadService(counted, path, change_source_factory=feed.factory)
        service.start()
        same_snapshot = counted.get()
        path.write_text(policy_text(allow=True), encoding="utf-8")
        await feed.send(path, service, 1)
        assert counted.get() is same_snapshot
        assert counted.swaps == 0

        path.write_text(policy_text(allow=False), encoding="utf-8")
        await feed.send(path, service, 2)
        assert counted.get().policy_hash != same_snapshot.policy_hash
        assert counted.swaps == 1
        await service.stop()
        assert service.task is None

    run(scenario())


def test_failure_dedup_recovery_deletion_and_floor_retention(tmp_path: Path) -> None:
    async def scenario() -> None:
        path = tmp_path / "active.yaml"
        path.write_text(policy_text(allow=True), encoding="utf-8")
        initial_result = load_policy_file(path, permitted_roots=("/",))
        holder = PolicyHolder(
            PolicySnapshot(
                initial_result.policy_set,
                initial_result.policy_hash,
                path.stem,
                path.resolve(),
            )
        )
        feed = ChangeFeed()
        warnings: list[dict[str, object]] = []
        service = ReloadService(
            holder,
            path,
            load_fn=lambda source: load_policy_file(source, permitted_roots=("/",)),
            emit_warning=warnings.append,
            change_source_factory=feed.factory,
        )
        service.start()
        initial = holder.get()

        invalid = "version: 1\npreset: invalid\n"
        path.write_text(invalid, encoding="utf-8")
        await feed.send(path, service, 1)
        await feed.send(path, service, 2)
        assert holder.get() is initial
        assert len(warnings) == 1
        assert warnings[0]["type"] == "policy.reload_warning"
        assert warnings[0]["file"] == path.name
        assert warnings[0]["policy_hash"] == initial.policy_hash
        assert isinstance(warnings[0]["message"], str)
        assert warnings[0]["message"].startswith("2:9:")
        assert invalid not in str(warnings[0])

        path.write_text(policy_text(allow=False), encoding="utf-8")
        await feed.send(path, service, 3)
        recovered = holder.get()
        assert recovered.policy_hash != initial.policy_hash
        assert len(warnings) == 1

        path.unlink()
        await feed.send(path, service, 4)
        assert holder.get() is recovered
        assert len(warnings) == 2
        await feed.send(path, service, 5)
        assert len(warnings) == 2

        path.write_text(
            "version: 1\npreset: balanced\nhard_deny: []\n"
            "allow:\n  - id: allow-docker\n"
            "    match: {kind: path, glob: /var/run/docker.sock}\n"
            "host_tools: {default: deny, allow: []}\ndefault: deny\n",
            encoding="utf-8",
        )
        await feed.send(path, service, 6)
        latest = holder.get()
        decision = latest.policy_set.evaluate(PolicyEvent(kind="path", path="/var/run/docker.sock"))
        assert decision.allow is False
        assert decision.rule_id == "floor.docker-var-run"
        await service.stop()

    run(scenario())


def test_loader_exception_is_contained_and_service_continues(tmp_path: Path) -> None:
    async def scenario() -> None:
        path = tmp_path / "active.yaml"
        path.write_text(policy_text(allow=True), encoding="utf-8")
        holder = PolicyHolder(make_snapshot(path))
        original = load_policy_file
        calls = 0
        warnings: list[dict[str, object]] = []
        feed = ChangeFeed()

        def load_fn(source: Path) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("secret content must not be logged")
            return original(source)

        service = ReloadService(
            holder,
            path,
            load_fn=load_fn,
            emit_warning=warnings.append,
            change_source_factory=feed.factory,
        )
        service.start()
        active = holder.get()
        path.write_text("broken first content", encoding="utf-8")
        await feed.send(path, service, 1)
        assert holder.get() is active
        assert "secret content" not in str(warnings)
        path.write_text(policy_text(allow=False), encoding="utf-8")
        await feed.send(path, service, 2)
        assert holder.get().policy_hash != active.policy_hash
        assert service.task is not None and not service.task.done()
        await service.stop()
        assert service.task is None

    run(scenario())


@pytest.mark.parametrize("replace_atomically", [False, True], ids=["in-place", "atomic-replace"])
def test_real_watchfiles_detects_edits(tmp_path: Path, replace_atomically: bool) -> None:
    async def scenario() -> None:
        path = tmp_path / "active.yaml"
        path.write_text(policy_text(allow=True), encoding="utf-8")
        holder = PolicyHolder(make_snapshot(path))
        service = ReloadService(holder, path, debounce_ms=250, step_ms=50)
        service.start()
        await asyncio.wait_for(service.wait_until_watching(), timeout=5)
        before = holder.get().policy_hash
        content = policy_text(allow=False)
        expected_path = tmp_path / "expected.yaml"
        expected_path.write_text(content, encoding="utf-8")
        expected_hash = make_snapshot(expected_path).policy_hash
        if replace_atomically:
            temporary = tmp_path / "active.yaml.tmp"
            temporary.write_text(content, encoding="utf-8")
            os.replace(temporary, path)
        else:
            path.write_text(content, encoding="utf-8")
        await asyncio.wait_for(service.wait_for_snapshot_hash(expected_hash), timeout=20)
        assert holder.get().policy_hash != before
        await service.stop()

    run(scenario())


def test_concurrent_evaluations_remain_bound_to_their_snapshot(tmp_path: Path) -> None:
    async def scenario() -> None:
        path = tmp_path / "active.yaml"
        valid_a = policy_text(allow=True, rule_id="rule-a")
        valid_b = policy_text(allow=False)
        path.write_text(valid_a, encoding="utf-8")
        holder = PolicyHolder(make_snapshot(path))
        hash_a = holder.get().policy_hash
        path.write_text(valid_b, encoding="utf-8")
        hash_b = make_snapshot(path).policy_hash
        path.write_text(valid_a, encoding="utf-8")
        feed = ChangeFeed()
        service = ReloadService(holder, path, change_source_factory=feed.factory)
        service.start()
        started = Event()
        finished = Event()
        results: list[tuple[str, bool]] = []
        errors: list[BaseException] = []
        evaluations = 0
        request = PolicyEvent(kind="network", host="a.example", port=443, protocol="tcp")

        def reader() -> None:
            nonlocal evaluations
            started.set()
            try:
                while not finished.is_set():
                    snapshot = holder.get()
                    decision = snapshot.policy_set.evaluate(request)
                    evaluations += 1
                    if evaluations % 64 == 0:
                        results.append((snapshot.policy_hash, decision.allow))
            except BaseException as error:
                errors.append(error)

        loop = asyncio.get_running_loop()
        with ThreadPoolExecutor(max_workers=1) as pool:
            reading = loop.run_in_executor(pool, reader)
            await asyncio.wait_for(loop.run_in_executor(None, started.wait), timeout=5)
            for count, content in enumerate(
                (valid_b, "version: broken\n", valid_a, valid_b, valid_a), start=1
            ):
                path.write_text(content, encoding="utf-8")
                await feed.send(path, service, count)
            finished.set()
            await asyncio.wait_for(reading, timeout=5)
        await service.stop()
        assert errors == []
        assert results
        assert all(
            (digest, allowed) in {(hash_a, True), (hash_b, False)} for digest, allowed in results
        )

    run(scenario())
