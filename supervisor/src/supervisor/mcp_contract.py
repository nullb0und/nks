"""Load the same tool catalog for the bridge and the supervisor."""

import json
from collections.abc import Iterator
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from jsonschema.validators import extend

ToolResult = dict[str, Any]
APP_NOT_RUNNING = "The sandbox app is not running. Ask the user to open it."
UPDATE_EXTENSION = "The sandbox app and extension versions differ. Update the extension."
CALL_CANCELLED = "Request cancelled."
INVALID_ARGUMENTS = "Invalid tool arguments."
TOOL_UNAVAILABLE = "This tool is not available in this version of the sandbox app."
TOOL_FAILED = "The sandbox app could not complete the request."


def _utf8(
    _validator: object, maximum: int, value: object, _schema: object
) -> Iterator[ValidationError]:
    if not isinstance(value, str):
        return
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        yield ValidationError("Expected UTF-8 text")
        return
    if size > maximum:
        yield ValidationError(f"UTF-8 text exceeds {maximum} bytes")


def _combined_utf8(
    validator: object, limit: dict[str, Any], value: object, schema: object
) -> Iterator[ValidationError]:
    if isinstance(value, dict) and all(isinstance(value.get(k), str) for k in limit["fields"]):
        yield from _utf8(
            validator, limit["maximum"], "".join(value[k] for k in limit["fields"]), schema
        )


MCP_VALIDATOR = extend(  # type: ignore[no-untyped-call]  # jsonschema's stub omits the signature.
    Draft202012Validator,
    {"x-maxUtf8Bytes": _utf8, "x-maxCombinedUtf8Bytes": _combined_utf8},
)


@cache
def load_catalog() -> dict[str, Any]:
    resource = files("supervisor").joinpath("_schemas", "mcp-tools.json")
    if not resource.is_file():
        resource = Path(__file__).resolve().parents[3] / "schemas" / "mcp-tools.json"
    result: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    return result


def tool_error(message: str) -> ToolResult:
    return {"isError": True, "content": [{"type": "text", "text": message}]}


def fixed_error(code: str) -> ToolResult:
    # Callers receive fresh data so a transport cannot mutate the cached fixture.
    return tool_error(load_catalog()["errors"][code]["content"][0]["text"])


class McpSchemas:
    def __init__(self) -> None:
        tools = load_catalog()["tools"]
        formats = FormatChecker()
        self.inputs = {
            tool["name"]: MCP_VALIDATOR(tool["inputSchema"], format_checker=formats)
            for tool in tools
        }
        self.outputs = {
            tool["name"]: MCP_VALIDATOR(tool["outputSchema"], format_checker=formats)
            for tool in tools
        }

    def success(self, name: str, data: dict[str, Any]) -> ToolResult:
        try:
            self.outputs[name].validate(data)
            text = json.dumps(data, ensure_ascii=False, allow_nan=False)
            text.encode("utf-8")
        except (ValueError, ValidationError):
            return tool_error(TOOL_FAILED)
        return {
            "isError": False,
            "content": [{"type": "text", "text": text}],
            "structuredContent": data,
        }
