"""Immutable policy inputs. No filesystem, network or shell execution."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Text = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
Pattern = Annotated[str, StringConstraints(min_length=1, max_length=256)]
ArgPattern = Annotated[str, StringConstraints(max_length=256)]
Argument = Annotated[str, StringConstraints(max_length=4096)]
Port = Annotated[int, Field(ge=1, le=65535)]
EventKind = Literal[
    "exec",
    "path",
    "file_read",
    "file_list",
    "file_write",
    "file_delete",
    "network",
    "syscall",
    "host_tool",
    "capability",
]


class FrozenModel(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always"
    )


class ExecMatch(FrozenModel):
    kind: Literal["exec"] = "exec"
    binary: Pattern
    argv: tuple[ArgPattern, ...] | None = Field(default=None, max_length=128)


class PathMatch(FrozenModel):
    kind: Literal["path", "file_write", "file_delete"] = "path"
    glob: Pattern


class NetworkMatch(FrozenModel):
    kind: Literal["network"] = "network"
    host: Pattern
    ports: tuple[Port, ...] = Field(min_length=1, max_length=256)
    protocol: Literal["tcp", "udp"]


class SyscallMatch(FrozenModel):
    kind: Literal["syscall"] = "syscall"
    names: tuple[Pattern, ...] = Field(min_length=1, max_length=128)


class HostToolMatch(FrozenModel):
    kind: Literal["host_tool"] = "host_tool"
    command: Pattern
    argv: tuple[ArgPattern, ...] | None = Field(default=None, max_length=128)


class CapabilityMatch(FrozenModel):
    kind: Literal["capability"] = "capability"
    name: Literal["begin_task", "session_info"]


Match = Annotated[
    ExecMatch | PathMatch | NetworkMatch | SyscallMatch | HostToolMatch | CapabilityMatch,
    Field(discriminator="kind"),
]


class Rule(FrozenModel):
    id: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    kind: Literal["hard_deny", "allow"]
    match: Match
    note: str = Field(default="", max_length=1024)


class PolicyEvent(FrozenModel):
    kind: EventKind
    command: Text | None = None
    argv: tuple[Argument, ...] = Field(default=(), max_length=128)
    cwd: Text | None = None
    path: Text | None = None
    host: Annotated[str, StringConstraints(min_length=1, max_length=253)] | None = None
    port: Port | None = None
    protocol: Literal["tcp", "udp"] | None = None
    syscall: Text | None = None
    capability: Literal["begin_task", "session_info"] | None = None

    @model_validator(mode="after")
    def shape(self) -> Self:
        required = {
            "exec": ("command", "cwd"),
            "host_tool": ("command", "cwd"),
            "path": ("path",),
            "file_read": ("path",),
            "file_list": ("path",),
            "file_write": ("path",),
            "file_delete": ("path",),
            "network": ("host", "port", "protocol"),
            "syscall": ("syscall",),
            "capability": ("capability",),
        }[self.kind]
        if any(getattr(self, name) is None for name in required):
            raise ValueError("Missing event fields")
        allowed = set(required) | ({"argv"} if self.kind in {"exec", "host_tool"} else set())
        if self.kind == "path":
            allowed.add("cwd")
        for name in type(self).model_fields:
            value = getattr(self, name)
            if name != "kind" and name not in allowed and value not in (None, ()):
                raise ValueError("Unexpected event fields")
            if isinstance(value, str) and any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise ValueError("Control characters are forbidden")
        if any(any(ord(c) < 32 or ord(c) == 127 for c in arg) for arg in self.argv):
            raise ValueError("Control characters are forbidden")
        return self


class Decision(FrozenModel):
    allow: bool
    source: Literal["rule", "default", "override"]
    rule_id: str | None = None
    # Internal diagnostics never appear in model serialization or agent replies.
    trace: tuple[str, ...] = Field(default=(), exclude=True)

    def to_verdict(self, request_id: str) -> dict[str, str | bool]:
        return {"id": request_id, "allow": self.allow}
