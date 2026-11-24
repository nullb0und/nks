"""Policy, quotas and snapshots for read access to a single project root."""

import hashlib
import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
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

from supervisor.policy import Decision, PolicySet
from supervisor.private_files import private_directory
from supervisor.project_paths import ProjectRoot, relative_parts

FILE_REQUESTS = frozenset({"file.request", "file.list"})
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
    ) -> None:
        self.root = root
        self.store = store
        self.copy = copy
        self.limits = limits
        self.protected = protected
        self._reads = 0
        self._bytes = 0
        self._lock = Lock()

    def _policy(self, path: Path, policy: PolicySet, kind: str) -> Decision:
        if any(path.is_relative_to(item) for item in self.protected):
            return Decision(allow=False, source="rule", rule_id="floor.supervisor-state")
        return policy.evaluate({"kind": kind, "path": str(path)})

    def prepare(
        self, kind: str, payload: dict[str, Any], policy: PolicySet, deadline: float
    ) -> FileAccess:
        if not self._lock.acquire(blocking=False):
            return FileAccess(metadata={"reason": "broker_busy"})
        try:
            return self._prepare(kind, payload, policy, deadline)
        except TimeoutError:
            return FileAccess(metadata={"reason": "broker_timeout"})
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
        is_list = kind == "file.list"
        parts = relative_parts(name, directory=is_list)
        candidate = self.root.path.joinpath(*parts)
        decision = self._policy(candidate, policy, "file_list" if is_list else "file_read")
        if not decision.allow:
            return FileAccess(decision)
        candidate = self.root.resolve(parts)
        if is_list:
            entries = self._list(candidate, policy, deadline)
            return FileAccess(decision, {"entries": len(entries)}, {"entries": entries})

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
        return FileAccess(decision, metadata, {"path": f"/host/{name}"}, data, info.st_mtime_ns)

    def _list(self, directory: Path, policy: PolicySet, deadline: float) -> list[dict[str, str]]:
        allowed = []
        response_bytes = 0
        with self.root.entries(directory) as entries:
            for entry in entries:
                if monotonic() >= deadline:
                    raise TimeoutError
                try:
                    relative_parts(entry.name)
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
                    if response_bytes > 900_000:
                        break  # Leave space for the v3 WebSocket envelope.
                    allowed.append({"name": entry.name, "type": entry_type})
                    if len(allowed) == 2000:
                        break
        return sorted(allowed, key=lambda item: item["name"])

    def grant(self, name: str, access: FileAccess) -> None:
        data = access.data
        if data is None:
            return
        private_directory(self.store.parent)
        with closing(sqlite3.connect(self.store)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS grants (
                path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mtime INTEGER NOT NULL,
                size INTEGER NOT NULL, granted_at TEXT NOT NULL)""")
            db.execute(
                "INSERT OR REPLACE INTO grants VALUES (?, ?, ?, ?, ?)",
                (
                    name,
                    access.metadata["sha256"],
                    access.mtime_ns,
                    len(data),
                    datetime.now(UTC).isoformat(),
                ),
            )
            self.copy(name, data)
