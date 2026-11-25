"""Watch one policy file and atomically publish validated snapshots."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from pathlib import Path

from watchfiles import awatch

from .holder import PolicyHolder, PolicySnapshot
from .loader import LoadResult, PolicyFileError, load_policy_file

ChangeSourceFactory = Callable[[Path], AsyncIterator[object]]
LoadPolicy = Callable[[Path], LoadResult]
WarningEmitter = Callable[[dict[str, object]], object]


def _watch_directory(directory: Path, *, debounce_ms: int, step_ms: int) -> AsyncIterator[object]:
    return awatch(directory, debounce=debounce_ms, step=step_ms)


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(128 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _load_candidate(
    path: Path, load_fn: LoadPolicy
) -> tuple[str, LoadResult | None, Exception | None]:
    try:
        digest = _file_digest(path)
    except Exception as error:
        digest = hashlib.sha256(f"unreadable:{type(error).__name__}".encode()).hexdigest()
        return digest, None, error
    try:
        return digest, load_fn(path), None
    except Exception as error:
        return digest, None, error


class ReloadService:
    """A session-owned watcher. Failed edits never replace the active snapshot."""

    def __init__(
        self,
        holder: PolicyHolder,
        source_path: Path,
        load_fn: LoadPolicy = load_policy_file,
        emit_warning: WarningEmitter | None = None,
        *,
        on_reload: Callable[[], Awaitable[None]] | None = None,
        change_source_factory: ChangeSourceFactory | None = None,
        debounce_ms: int = 300,
        step_ms: int = 50,
    ) -> None:
        self.holder = holder
        self.source_path = source_path.resolve()
        self.load_fn = load_fn
        self.emit_warning = emit_warning or (lambda _event: None)
        self.on_reload = on_reload
        self.change_source_factory = change_source_factory or (
            lambda directory: _watch_directory(directory, debounce_ms=debounce_ms, step_ms=step_ms)
        )
        self.debounce_ms = debounce_ms
        self.step_ms = step_ms
        self._task: asyncio.Task[None] | None = None
        self._last_failure_digest: str | None = None
        self._attempt_count = 0
        self._warning_count = 0
        self._attempt_condition = asyncio.Condition()
        self._watch_ready = asyncio.Event()

    @property
    def task(self) -> asyncio.Task[None] | None:
        return self._task

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.create_task(
            self._watch(), name=f"policy-reload:{self.source_path.name}"
        )

    async def stop(self) -> None:
        task = self._task
        if task is None:
            return
        if not task.done():
            task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        self._task = None

    async def wait_for_attempts(self, count: int) -> None:
        """Wait until at least ``count`` relevant change batches have been handled."""
        async with self._attempt_condition:
            await self._attempt_condition.wait_for(lambda: self._attempt_count >= count)

    async def wait_for_snapshot_hash(self, policy_hash: str) -> None:
        async with self._attempt_condition:
            await self._attempt_condition.wait_for(
                lambda: self.holder.get().policy_hash == policy_hash
            )

    async def wait_for_warnings(self, count: int) -> None:
        async with self._attempt_condition:
            await self._attempt_condition.wait_for(lambda: self._warning_count >= count)

    async def wait_until_watching(self) -> None:
        """Wait until the change source has started consuming its directory."""
        await self._watch_ready.wait()

    async def _watch(self) -> None:
        source = self.change_source_factory(self.source_path.parent)
        iterator = source.__aiter__()
        pending: asyncio.Future[object] = asyncio.ensure_future(iterator.__anext__())
        await asyncio.sleep(0)
        self._watch_ready.set()
        try:
            while True:
                try:
                    batch = await pending
                except StopAsyncIteration:
                    return
                if not self._contains_target(batch):
                    pending = asyncio.ensure_future(iterator.__anext__())
                    continue
                try:
                    await self._reload()
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    await self._warn(
                        hashlib.sha256(f"unexpected:{type(error).__name__}".encode()).hexdigest(),
                        f"Reload failed ({type(error).__name__})",
                    )
                finally:
                    async with self._attempt_condition:
                        self._attempt_count += 1
                        self._attempt_condition.notify_all()
                pending = asyncio.ensure_future(iterator.__anext__())
        finally:
            if not pending.done():
                pending.cancel()
                with suppress(asyncio.CancelledError, StopAsyncIteration):
                    await pending
            close = getattr(source, "aclose", None)
            if close is not None:
                await close()

    async def _reload(self) -> None:
        worker = asyncio.create_task(
            asyncio.to_thread(_load_candidate, self.source_path, self.load_fn)
        )
        try:
            await asyncio.shield(worker)
            digest, loaded, error = worker.result()
        except asyncio.CancelledError:
            # asyncio.to_thread cannot stop its worker. Join it before service shutdown completes.
            await asyncio.shield(worker)
            raise
        if error is not None or loaded is None:
            await self._warn(digest, self._failure_message(error))
            return

        self._last_failure_digest = None
        current = self.holder.get()
        if loaded.policy_hash == current.policy_hash:
            return
        replacement = PolicySnapshot(
            policy_set=loaded.policy_set,
            policy_hash=loaded.policy_hash,
            source_name=self.source_path.stem,
            source_path=self.source_path,
        )
        self.holder.swap(replacement)
        if self.on_reload is not None:
            await self.on_reload()

    async def _warn(self, digest: str, message: str) -> None:
        if self._last_failure_digest == digest:
            return
        self._last_failure_digest = digest
        sanitized = "".join(
            character for character in message if ord(character) >= 32 and ord(character) != 127
        )[:240]
        event: dict[str, object] = {
            "type": "policy.reload_warning",
            "file": self.source_path.name,
            "message": sanitized or "Policy reload failed",
            "policy_hash": self.holder.get().policy_hash,
        }
        try:
            outcome = self.emit_warning(event)
            if inspect.isawaitable(outcome):
                await outcome
        except Exception:
            # A failed audit sink must not terminate watching or affect decisions.
            pass
        async with self._attempt_condition:
            self._warning_count += 1
            self._attempt_condition.notify_all()

    @staticmethod
    def _failure_message(error: Exception | None) -> str:
        if isinstance(error, PolicyFileError) and error.diagnostics:
            diagnostic = error.diagnostics[0]
            return f"{diagnostic.line}:{diagnostic.column}: {diagnostic.message}"
        if isinstance(error, OSError):
            return f"Policy file unavailable ({type(error).__name__})"
        return f"Policy reload failed ({type(error).__name__ if error is not None else 'Error'})"

    def _contains_target(self, batch: object) -> bool:
        target = self.source_path.name
        expected = target.casefold() if os.name == "nt" else target
        for changed_path in self._changed_paths(batch):
            candidate = Path(changed_path).name
            candidate = candidate.casefold() if os.name == "nt" else candidate
            if candidate == expected:
                return True
        return False

    @classmethod
    def _changed_paths(cls, batch: object) -> tuple[str, ...]:
        if isinstance(batch, (str, os.PathLike)):
            return (os.fspath(batch),)
        if (
            isinstance(batch, tuple)
            and len(batch) == 2
            and isinstance(batch[1], (str, os.PathLike))
        ):
            return (os.fspath(batch[1]),)
        if isinstance(batch, (set, frozenset, list, tuple)):
            paths: list[str] = []
            for item in batch:
                if isinstance(item, (str, os.PathLike)):
                    paths.append(os.fspath(item))
                elif (
                    isinstance(item, tuple)
                    and len(item) == 2
                    and isinstance(item[1], (str, os.PathLike))
                ):
                    paths.append(os.fspath(item[1]))
            return tuple(paths)
        return ()
