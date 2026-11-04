"""Provider-neutral content blocks and response events; independent of the v1 wire schema."""

from collections.abc import AsyncIterator
from typing import Annotated, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]
Name = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
StopReason = Literal["end_turn", "tool_use", "max_tokens", "error"]


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, allow_inf_nan=False, hide_input_in_errors=True
    )


class TextBlock(Contract):
    type: Literal["text"] = "text"
    text: str


class ToolCall(Contract):
    type: Literal["tool_call"] = "tool_call"
    id: Identifier
    name: Name
    arguments: dict[str, JsonValue]


class ToolResult(Contract):
    type: Literal["tool_result"] = "tool_result"
    tool_call_id: Identifier
    content: str
    is_error: bool = False


ContentBlock = Annotated[TextBlock | ToolCall | ToolResult, Field(discriminator="type")]


class Message(Contract):
    role: Literal["system", "user", "assistant", "tool"]
    content: list[ContentBlock] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def allowed_blocks(self) -> Self:
        if all(isinstance(block, TextBlock) and not block.text for block in self.content):
            raise ValueError("Messages must have content")
        for block in self.content:
            if self.role == "system" and not isinstance(block, TextBlock):
                raise ValueError("System messages contain text only")
            if isinstance(block, ToolCall) and self.role != "assistant":
                raise ValueError("Only assistant messages contain tool calls")
            if isinstance(block, ToolResult) and self.role not in {"user", "tool"}:
                raise ValueError("Tool results belong to user/tool messages")
            if self.role == "tool" and not isinstance(block, ToolResult):
                raise ValueError("Tool messages contain results only")
        if any(isinstance(b, ToolResult) for b in self.content):
            seen_text = False
            for block in self.content:
                if isinstance(block, TextBlock):
                    seen_text = True
                elif seen_text:
                    raise ValueError("Tool results must precede user text")
        return self


class Tool(Contract):
    name: Name
    description: str = Field(default="", max_length=4096)
    input_schema: dict[str, JsonValue]

    @model_validator(mode="after")
    def object_schema(self) -> Self:
        if self.input_schema.get("type") != "object":
            raise ValueError("Tool input schema must describe an object")
        return self


class Parameters(Contract):
    model_alias: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_-]*$")
    max_tokens: int = Field(default=1024, ge=1, le=32768)
    temperature: float | None = Field(default=None, ge=0, le=1)
    stop: list[str] = Field(default_factory=list, max_length=4)

    @model_validator(mode="after")
    def bounded_stops(self) -> Self:
        if any(not 1 <= len(value) <= 256 for value in self.stop):
            raise ValueError("Invalid stop sequence")
        return self


class ProviderRequest(Contract):
    provider: Literal["anthropic"] = "anthropic"
    messages: list[Message] = Field(min_length=1, max_length=512)
    tools: list[Tool] = Field(default_factory=list, max_length=128)
    params: Parameters
    stream: bool = False

    @model_validator(mode="after")
    def correlated_history(self) -> Self:
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("Tool names must be unique")
        used: set[str] = set()
        pending: set[str] = set()
        conversation = False
        previous_role = ""
        for message in self.messages:
            if message.role == "system":
                if conversation:
                    raise ValueError("System messages must precede the conversation")
                continue
            role = "user" if message.role == "tool" else message.role
            if not conversation and role != "user":
                raise ValueError("A conversation starts with a user message")
            conversation = True
            results = [b for b in message.content if isinstance(b, ToolResult)]
            if pending and (role != "user" or not results):
                raise ValueError("Tool calls require immediate results")
            for result in results:
                if result.tool_call_id not in pending:
                    raise ValueError("Unmatched or duplicate tool result")
                pending.remove(result.tool_call_id)
            if pending and any(isinstance(block, TextBlock) for block in message.content):
                raise ValueError("All tool results must precede new user text")
            calls = [b for b in message.content if isinstance(b, ToolCall)]
            if role == "assistant" and pending:
                raise ValueError("Unresolved tool results")
            for call in calls:
                if call.id in used:
                    raise ValueError("Tool call IDs must be unique")
                used.add(call.id)
                pending.add(call.id)
            previous_role = role
        if not conversation or pending or previous_role != "user":
            raise ValueError("A request ends with a user turn and resolved tool results")
        return self


class GatewayError(Contract):
    code: str
    message: str
    retryable: bool


class ProviderErrorResponse(Contract):
    error: GatewayError


class MessageStart(Contract):
    type: Literal["message_start"] = "message_start"
    id: Identifier
    model_alias: str


class TextDelta(Contract):
    type: Literal["text_delta"] = "text_delta"
    index: int = Field(ge=0)
    text: str


class ToolCallDelta(Contract):
    type: Literal["tool_call_delta"] = "tool_call_delta"
    index: int = Field(ge=0)
    id: Identifier
    name: Name
    arguments_delta: str


class ToolCallComplete(Contract):
    type: Literal["tool_call_complete"] = "tool_call_complete"
    index: int = Field(ge=0)
    id: Identifier
    name: Name
    arguments: dict[str, JsonValue]


class Usage(Contract):
    type: Literal["usage"] = "usage"
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_read_input_tokens: int = Field(default=0, ge=0)
    cache_creation_input_tokens: int = Field(default=0, ge=0)


class MessageStop(Contract):
    type: Literal["message_stop"] = "message_stop"
    stop_reason: StopReason
    error: GatewayError | None = None


Event = Annotated[
    MessageStart | TextDelta | ToolCallDelta | ToolCallComplete | Usage | MessageStop,
    Field(discriminator="type"),
]


class Completion(Contract):
    id: Identifier
    model_alias: str
    content: list[TextBlock | ToolCall]
    usage: Usage
    stop_reason: StopReason


class Capabilities(Contract):
    streaming: bool = True
    tools: bool = True
    parallel_tools: bool = True
    images: bool = False
    temperature: bool = False


class Adapter(Protocol):
    @property
    def capabilities(self) -> Capabilities: ...

    def stream(self, request: ProviderRequest) -> AsyncIterator[Event]: ...

    async def complete(self, request: ProviderRequest) -> Completion: ...

    def map_error(self, error: Exception) -> "ProviderError": ...


class ProviderError(Exception):
    def __init__(self, code: str, message: str, retryable: bool, status: int = 502):
        super().__init__(code)
        self.detail = GatewayError(code=code, message=message, retryable=retryable)
        self.status = status
