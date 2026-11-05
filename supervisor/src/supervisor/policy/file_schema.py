"""Strict SA policy file models. Regenerate JSON Schema with:

uv run python -c "from supervisor.policy.file_schema import write_json_schema; write_json_schema()"
"""

import json
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator

from .models import Match


class FileModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


RuleId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
Preset = Literal["strict", "balanced", "permissive"]


class FileRule(FileModel):
    id: RuleId
    note: str | None = None
    match: Match

    @model_validator(mode="before")
    @classmethod
    def yaml_sequences(cls, value: Any) -> Any:
        if isinstance(value, dict):
            value = dict(value)
            match = value.get("match")
            if isinstance(match, dict):
                match = dict(match)
                for key in ("argv", "ports", "names"):
                    if isinstance(match.get(key), list):
                        match[key] = tuple(match[key])
                value["match"] = match
        return value


class HostTools(FileModel):
    default: Literal["deny"]
    allow: tuple[FileRule, ...]

    @model_validator(mode="before")
    @classmethod
    def yaml_sequences(cls, value: Any) -> Any:
        if isinstance(value, dict) and isinstance(value.get("allow"), list):
            value = dict(value)
            value["allow"] = tuple(value["allow"])
        return value


class PolicyFile(FileModel):
    version: Literal[1]
    preset: Preset
    hard_deny: tuple[FileRule, ...]
    allow: tuple[FileRule, ...]
    host_tools: HostTools
    default: Literal["deny"]

    @model_validator(mode="before")
    @classmethod
    def yaml_sequences(cls, value: Any) -> Any:
        if isinstance(value, dict):
            value = dict(value)
            for key in ("hard_deny", "allow"):
                if isinstance(value.get(key), list):
                    value[key] = tuple(value[key])
        return value

    @model_validator(mode="after")
    def section_match_kinds(self) -> Self:
        from .models import HostToolMatch

        for rule in (*self.hard_deny, *self.allow):
            if isinstance(rule.match, HostToolMatch):
                raise ValueError("host_tool matches belong under host_tools.allow")
        for rule in self.host_tools.allow:
            if not isinstance(rule.match, HostToolMatch):
                raise ValueError("host_tools.allow requires host_tool matches")
        return self


def policy_file_schema() -> dict[str, Any]:
    schema = PolicyFile.model_json_schema(mode="validation")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return schema


def write_json_schema(path: Path | None = None) -> None:
    destination = path or Path(__file__).parents[3] / "schemas" / "policy-file.schema.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(policy_file_schema(), indent=2) + "\n", encoding="utf-8")
