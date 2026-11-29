"""Policy, quotas and snapshots for read access to a single project root."""

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Any

from detect_secrets.plugins.artifactory import ArtifactoryDetector
from detect_secrets.plugins.aws import AWSKeyDetector
from detect_secrets.plugins.azure_storage_key import AzureStorageKeyDetector
from detect_secrets.plugins.basic_auth import BasicAuthDetector
from detect_secrets.plugins.cloudant import CloudantDetector
from detect_secrets.plugins.discord import DiscordBotTokenDetector
from detect_secrets.plugins.github_token import GitHubTokenDetector
from detect_secrets.plugins.gitlab_token import GitLabTokenDetector
from detect_secrets.plugins.high_entropy_strings import (
    Base64HighEntropyString,
    HexHighEntropyString,
)
from detect_secrets.plugins.ibm_cloud_iam import IbmCloudIamDetector
from detect_secrets.plugins.ibm_cos_hmac import IbmCosHmacDetector
from detect_secrets.plugins.jwt import JwtTokenDetector
from detect_secrets.plugins.keyword import CONFIG_DENYLIST_REGEX_TO_GROUP, KeywordDetector
from detect_secrets.plugins.mailchimp import MailchimpDetector
from detect_secrets.plugins.npm import NpmDetector
from detect_secrets.plugins.openai import OpenAIDetector
from detect_secrets.plugins.private_key import PrivateKeyDetector
from detect_secrets.plugins.pypi_token import PypiTokenDetector
from detect_secrets.plugins.sendgrid import SendGridDetector
from detect_secrets.plugins.slack import SlackDetector
from detect_secrets.plugins.softlayer import SoftlayerDetector
from detect_secrets.plugins.square_oauth import SquareOAuthDetector
from detect_secrets.plugins.stripe import StripeDetector
from detect_secrets.plugins.telegram_token import TelegramBotTokenDetector
from detect_secrets.plugins.twilio import TwilioKeyDetector

from supervisor.docker_mgr import DockerFailure
from supervisor.file_changes import (
    FILE_MUTATIONS,
    FILE_WRITE_LIMIT,
    HASH,
    ChangeDenied,
    FileChange,
    commit_change,
    grant_database,
    plan_change,
    restore_backup,
    save_grant,
)
from supervisor.policy import Decision, PolicySet
from supervisor.project_archive import WorkspaceFile, workspace_parts
from supervisor.project_paths import ProjectConflict, ProjectLocked, ProjectRoot, relative_parts
from supervisor.secret_filter import filter_secrets

FILE_REQUESTS = frozenset({"file.request", "file.list"}) | FILE_MUTATIONS
_DENY = Decision(allow=False, source="default")
_DETECTORS = (
    PrivateKeyDetector(),
    AWSKeyDetector(),
    AzureStorageKeyDetector(),
    BasicAuthDetector(),
    GitHubTokenDetector(),
    GitLabTokenDetector(),
    NpmDetector(),
    PypiTokenDetector(),
    OpenAIDetector(),
    JwtTokenDetector(),
    SlackDetector(),
    StripeDetector(),
    SendGridDetector(),
    ArtifactoryDetector(),
    CloudantDetector(),
    DiscordBotTokenDetector(),
    IbmCloudIamDetector(),
    IbmCosHmacDetector(),
    MailchimpDetector(),
    SoftlayerDetector(),
    SquareOAuthDetector(),
    TelegramBotTokenDetector(),
    TwilioKeyDetector(),
)
_ENTROPY_DETECTORS = (Base64HighEntropyString(), HexHighEntropyString())
_KEYWORD = KeywordDetector()
_BINARY = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\udc80-\udcff]")
# Every pattern in these pinned detector classes contains at least one marker.
# Skip expensive unanchored searches when the pattern cannot possibly match.
_MARKERS = {
    ArtifactoryDetector: ("akc", "ap"),
    CloudantDetector: ("cl",),
    IbmCloudIamDetector: ("key", "pwd", "pass", "token"),
    MailchimpDetector: ("-us",),
    TelegramBotTokenDetector: (":",),
}
_KEYWORDS = ("key", "pass", "pwd", "secret", "contra")


def _secret(data: bytes, deadline: float) -> tuple[str | None, bool]:
    text = data.decode("utf-8", errors="surrogateescape")
    binary = _BINARY.search(text) is not None
    # Scan ASCII/UTF-8 strings embedded in binaries and NUL-padded text, too.
    for decoded in (text, text.replace("\0", "")) if "\0" in text else (text,):
        folded = decoded.casefold()
        for detector in _DETECTORS:
            if monotonic() >= deadline:
                raise TimeoutError
            if (markers := _MARKERS.get(type(detector))) and not any(
                marker in folded for marker in markers
            ):
                continue
            # analyze_string uses local patterns only, without verification or
            # inline allowlist directives supplied by the file author.
            if next(detector.analyze_string(decoded), None) is not None:
                return str(detector.secret_type), binary
        if (
            any(marker in folded for marker in _KEYWORDS)
            and next(_KEYWORD.analyze_string(decoded, CONFIG_DENYLIST_REGEX_TO_GROUP), None)
            is not None
        ):
            return str(_KEYWORD.secret_type), binary
        for entropy in _ENTROPY_DETECTORS:
            for match in entropy.regex.finditer(decoded):
                if monotonic() >= deadline:
                    raise TimeoutError
                if entropy.calculate_shannon_entropy(match.group(2)) > entropy.entropy_limit:
                    return str(entropy.secret_type), binary
    if monotonic() >= deadline:
        raise TimeoutError
    return None, binary


@dataclass(frozen=True)
class FileLimits:
    file_bytes: int = 10 * 1024**2
    session_bytes: int = 200 * 1024**2
    reads: int = 1000

    def __post_init__(self) -> None:
        if min(self.file_bytes, self.session_bytes, self.reads) < 1:
            raise ValueError("File broker limits must be positive")

    @classmethod
    def from_env(cls) -> "FileLimits":
        return cls(
            file_bytes=int(os.getenv("SAW_FILE_MAX_BYTES", str(cls.file_bytes))),
            session_bytes=int(os.getenv("SAW_FILE_SESSION_BYTES", str(cls.session_bytes))),
            reads=int(os.getenv("SAW_FILE_MAX_READS", str(cls.reads))),
        )


@dataclass(frozen=True)
class FileAccess:
    decision: Decision = _DENY
    metadata: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] | None = None
    data: bytes | None = field(default=None, repr=False)
    mtime_ns: int = 0
    change: FileChange | None = field(default=None, repr=False)


def _metadata(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink


class FileBroker:
    def __init__(
        self,
        root: ProjectRoot,
        store: Path,
        copy: Callable[[str, bytes], None],
        limits: FileLimits,
        protected: tuple[Path, ...],
        pull: Callable[[str, int, float], WorkspaceFile] | None = None,
    ) -> None:
        self.root = root
        self.store = store
        self.copy = copy
        self.limits = limits
        self.protected = protected
        self.pull = pull
        self._reads = 0
        self._bytes = 0
        self._lock = Lock()

    def _policy(self, path: Path, policy: PolicySet, kind: str) -> Decision:
        if any(path.is_relative_to(item) for item in self.protected):
            return Decision(allow=False, source="rule", rule_id="floor.supervisor-state")
        return policy.evaluate({"kind": kind, "path": str(path)})

    def prepare(
        self,
        kind: str,
        payload: dict[str, Any],
        policy: PolicySet,
        deadline: float,
        *,
        content: bytes | None = None,
        pull: Callable[[str, int, float], WorkspaceFile] | None = None,
    ) -> FileAccess:
        if not self._lock.acquire(blocking=False):
            return FileAccess(metadata={"reason": "broker_busy"})
        try:
            if kind in FILE_MUTATIONS:
                return self._prepare_change(kind, payload, policy, deadline, content, pull)
            return self._prepare(kind, payload, policy, deadline)
        except TimeoutError:
            return FileAccess(metadata={"reason": "broker_timeout"})
        except ProjectConflict:
            return FileAccess(metadata={"reason": "conflict"})
        except ProjectLocked:
            return FileAccess(metadata={"reason": "locked"})
        except ChangeDenied as error:
            return FileAccess(metadata={"reason": str(error)})
        except (OSError, ValueError):
            return FileAccess(metadata={"reason": "invalid_project_entry"})
        finally:
            self._lock.release()

    def _prepare(
        self, kind: str, payload: dict[str, Any], policy: PolicySet, deadline: float
    ) -> FileAccess:
        if payload.keys() != {"path"} or not isinstance(payload["path"], str):
            return FileAccess(metadata={"reason": "invalid_payload"})
        name = payload["path"]
        if filter_secrets(name).changed:
            return FileAccess(metadata={"reason": "secret_path"})
        is_list = kind == "file.list"
        parts = relative_parts(name, directory=is_list)
        candidate = self.root.path.joinpath(*parts)
        decision = self._policy(candidate, policy, "file_list" if is_list else "file_read")
        if not decision.allow:
            return FileAccess(decision)
        candidate = self.root.resolve(parts)
        if is_list:
            entries, truncated = self._list(candidate, policy, deadline)
            return FileAccess(
                decision, {"entries": len(entries), "truncated": truncated}, {"entries": entries}
            )

        with self.root.open_file(candidate) as stream:
            info = os.fstat(stream.fileno())
            size = info.st_size
            budget = min(self.limits.file_bytes, self.limits.session_bytes - self._bytes)
            if self._reads >= self.limits.reads or size > budget:
                return FileAccess(
                    decision.model_copy(update={"allow": False}),
                    {
                        "size": size,
                        "reason": "file_limit",
                    },
                )
            self._reads += 1
            data = stream.read(min(size + 1, budget + 1))
            self._bytes += len(data)
            if len(data) != size or _metadata(os.fstat(stream.fileno())) != _metadata(info):
                return FileAccess(
                    decision.model_copy(update={"allow": False}),
                    {
                        "size": size,
                        "reason": "file_changed",
                    },
                )
        sha256 = hashlib.sha256(data).hexdigest()
        secret_type, binary = _secret(data, deadline)
        metadata = {"size": size, "sha256": sha256, "binary": binary}
        if secret_type is not None:
            return FileAccess(
                decision.model_copy(update={"allow": False}),
                {
                    **metadata,
                    "reason": "secret_detected",
                    "secret_type": secret_type,
                },
            )
        return FileAccess(
            decision, metadata, {"path": f"/host/{name}", "sha256": sha256}, data, info.st_mtime_ns
        )

    def _prepare_change(
        self,
        kind: str,
        payload: dict[str, Any],
        policy: PolicySet,
        deadline: float,
        content: bytes | None,
        pull: Callable[[str, int, float], WorkspaceFile] | None,
    ) -> FileAccess:
        deleting = kind == "file.delete"
        keys = {"path", "base_hash"} if deleting else {"path", "base_hash", "container_path"}
        if payload.keys() != keys or not isinstance(name := payload["path"], str):
            raise ChangeDenied("invalid_payload")
        base = payload["base_hash"]
        if filter_secrets(name).changed:
            raise ChangeDenied("secret_path")
        if (
            base is None
            and deleting
            or base is not None
            and (not isinstance(base, str) or HASH.fullmatch(base) is None)
        ):
            raise ChangeDenied("invalid_payload")
        target = self.root.path.joinpath(*relative_parts(name))
        decision = self._policy(target, policy, "file_delete" if deleting else "file_write")
        if not decision.allow:
            return FileAccess(decision)
        with grant_database(self.store) as db:
            grant = db.execute("SELECT sha256 FROM grants WHERE path = ?", (name,)).fetchone()
        if (grant[0] if grant else None) != base:
            raise ProjectConflict("Expected the current grant hash")
        limit = min(FILE_WRITE_LIMIT, self.limits.file_bytes)
        previous = self.root.snapshot(target, limit, deadline)
        if (previous.sha256 if previous else None) != base:
            raise ProjectConflict("Host file changed since grant")
        source = ""
        data = None
        executable = False
        if not deleting:
            source = payload["container_path"]
            reader = pull or self.pull
            if not isinstance(source, str) or (content is None and reader is None):
                raise ChangeDenied("invalid_workspace_file")
            try:
                workspace_parts(source)
                budget = min(limit, self.limits.session_bytes - self._bytes)
                if budget < 0 or self._reads >= self.limits.reads:
                    raise ChangeDenied("file_limit")
                self._reads += 1
                if content is not None:
                    incoming = WorkspaceFile(
                        content,
                        os.name != "nt"
                        and previous is not None
                        and bool(previous.info.st_mode & 0o111),
                    )
                else:
                    assert reader is not None
                    incoming = reader(source, budget, deadline)
                data, executable = incoming.data, incoming.executable
            except (ChangeDenied, TimeoutError):
                raise
            except (DockerFailure, ValueError, OSError):
                raise ChangeDenied("invalid_workspace_file") from None
            self._bytes += len(data)
            if len(data) > budget:
                raise ChangeDenied("file_limit")
        change = plan_change(
            name, previous, data, executable, source, policy.max_write_growth, _secret, deadline
        )
        if change.data is not None and len(change.data) > limit:
            raise ChangeDenied("file_limit")
        metadata = {
            "base_hash": base,
            "sha256": change.sha256,
            "change_id": change.id,
            "added": change.added,
            "removed": change.removed,
            "diff_sha256": hashlib.sha256(change.diff.encode()).hexdigest(),
        }
        result = (
            {"path": name, "deleted": True} if deleting else {"path": name, "sha256": change.sha256}
        )
        return FileAccess(decision, metadata, result, change=change)

    def _list(
        self, directory: Path, policy: PolicySet, deadline: float
    ) -> tuple[list[dict[str, str]], bool]:
        allowed: list[dict[str, str]] = []
        truncated = False
        response_bytes = 0
        with self.root.entries(directory) as entries:
            for entry in entries:
                if monotonic() >= deadline:
                    raise TimeoutError
                try:
                    relative_parts(entry.name)
                    if filter_secrets(entry.name).changed:
                        continue
                    # Windows DirEntry.stat leaves link count at zero. Query
                    # the entry itself for the same hard-link check as reads.
                    info = (
                        (directory / entry.name).lstat()
                        if os.name == "nt"
                        else entry.stat(follow_symlinks=False)
                    )
                except (ValueError, OSError):
                    continue
                if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    entry_type = "directory"
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    entry_type = "file"
                else:
                    continue
                if self._policy(directory / entry.name, policy, "file_read").allow:
                    response_bytes += len(json.dumps(entry.name, ensure_ascii=False).encode()) + 40
                    if response_bytes > 900_000 or len(allowed) == 2000:
                        truncated = True
                        break  # Leave space for the v3 WebSocket envelope.
                    allowed.append({"name": entry.name, "type": entry_type})
        return sorted(allowed, key=lambda item: item["name"]), truncated

    def grant(self, name: str, access: FileAccess) -> None:
        data = access.data
        if data is None:
            return
        with self._lock, grant_database(self.store) as db:
            save_grant(db, name, access.metadata["sha256"], len(data), access.mtime_ns)
            self.copy(name, data)

    def apply_change(self, change: FileChange, deadline: float, active: Callable[[], bool]) -> None:
        with self._lock:
            commit_change(self.store, self.root, change, deadline, active)

    def restore(self, backup_id: str) -> str:
        with self._lock:
            return restore_backup(self.store, backup_id, self.protected)
