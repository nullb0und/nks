"""The normalized SA-7 model-request contract, published in OpenAPI."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^\S+$")]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class ToolCall(Contract):
    id: Identifier
    name: str = Field(min_length=1)
    arguments: dict[str, JsonValue]


class Message(Contract):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_call_id: Identifier | None = None
    tool_calls: list[ToolCall] | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def tool_fields(self) -> Self:
        if (self.role == "tool") != (self.tool_call_id is not None):
            raise ValueError("Tool results require a correlation ID")
        if self.tool_calls is not None and self.role != "assistant":
            raise ValueError("Only assistant messages contain tool calls")
        if ("tool_call_id" in self.model_fields_set and self.tool_call_id is None) or (
            "tool_calls" in self.model_fields_set and self.tool_calls is None
        ):
            raise ValueError("Optional tool fields cannot be null")
        return self


class ChatRequest(Contract):
    provider: Literal["openai", "google", "anthropic"]
    model: str = Field(min_length=1)
    messages: list[Message] = Field(min_length=1)
    parameters: dict[str, JsonValue] = Field(default_factory=dict)
    stream: bool = False


class ErrorDetail(Contract):
    code: str
    message: str


class ErrorResponse(Contract):
    error: ErrorDetail
