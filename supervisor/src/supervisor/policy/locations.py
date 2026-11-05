"""Resolve user policy names and read-only shipped preset paths."""

import re
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Literal

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
PolicySource = Literal["user", "preset"]


class PolicyLocationError(ValueError):
    """A policy reference is invalid, missing, or escapes its configured directory."""


@dataclass(frozen=True)
class PolicyInfo:
    name: str
    source: PolicySource
    path: Path


@dataclass(frozen=True)
class PolicyLocations:
    data_dir: Path
    presets_dir: Path

    @property
    def user_dir(self) -> Path:
        return self.data_dir / "policies"

    def resolve_policy(self, ref: str | Path, *, allow_explicit_path: bool = False) -> Path:
        text = str(ref)
        if self._is_explicit_path(text) or Path(text).suffix == ".yaml":
            if not allow_explicit_path:
                raise PolicyLocationError("Explicit policy paths are not allowed")
            candidate = Path(text)
            if candidate.suffix != ".yaml":
                raise PolicyLocationError("Policy files must use the .yaml extension")
            try:
                resolved = candidate.resolve(strict=True)
            except (OSError, ValueError) as error:
                raise PolicyLocationError(
                    "Policy file does not exist or cannot be resolved"
                ) from error
            if not resolved.is_file():
                raise PolicyLocationError("Policy path is not a file")
            return resolved

        self._validate_name(text)
        for directory in (self.user_dir, self.presets_dir):
            found_path = self._find_exact(directory, f"{text}.yaml")
            if found_path is not None:
                return found_path
        raise PolicyLocationError(f"Unknown policy name: {text}")

    def list_policies(self) -> tuple[PolicyInfo, ...]:
        found: dict[str, PolicyInfo] = {}
        directories: tuple[tuple[Path, PolicySource], ...] = (
            (self.user_dir, "user"),
            (self.presets_dir, "preset"),
        )
        for directory, source in directories:
            if directory.is_symlink():
                continue
            try:
                entries = sorted(directory.iterdir(), key=lambda item: item.name)
            except OSError:
                continue
            for entry in entries:
                if entry.suffix != ".yaml":
                    continue
                name = entry.stem
                try:
                    self._validate_name(name)
                    resolved = self._confined_file(directory, entry)
                except PolicyLocationError:
                    continue
                found.setdefault(name, PolicyInfo(name, source, resolved))
        return tuple(found.values())

    @staticmethod
    def _is_explicit_path(ref: str) -> bool:
        return (
            Path(ref).is_absolute()
            or PureWindowsPath(ref).is_absolute()
            or "/" in ref
            or "\\" in ref
        )

    @staticmethod
    def _validate_name(name: str) -> None:
        if (
            not _NAME.fullmatch(name)
            or ".." in name
            or name.endswith(".yaml")
            or "/" in name
            or "\\" in name
            or Path(name).is_absolute()
            or PureWindowsPath(name).is_absolute()
        ):
            raise PolicyLocationError("Policy name must be a lowercase file stem")

    @classmethod
    def _find_exact(cls, directory: Path, filename: str) -> Path | None:
        if directory.is_symlink():
            raise PolicyLocationError("Policy directory cannot be a symlink")
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError:
            return None
        for entry in entries:
            if entry.name == filename:
                return cls._confined_file(directory, entry)
        return None

    @staticmethod
    def _confined_file(directory: Path, candidate: Path) -> Path:
        try:
            root = directory.resolve(strict=True)
            resolved = candidate.resolve(strict=True)
        except (OSError, ValueError) as error:
            raise PolicyLocationError("Policy path does not exist or cannot be resolved") from error
        if not resolved.is_relative_to(root):
            raise PolicyLocationError("Policy symlink escapes its policy directory")
        if not resolved.is_file():
            raise PolicyLocationError("Policy path is not a file")
        return resolved
