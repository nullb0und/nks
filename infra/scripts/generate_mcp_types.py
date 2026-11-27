"""Generate the supervisor's MCP argument and result types from the tool contract."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "schemas" / "mcp-tools.json"
OUTPUT = ROOT / "supervisor" / "src" / "supervisor" / "mcp_types.py"
PRIMITIVES = {"boolean": "bool", "integer": "int", "string": "str"}


def type_name(key: str) -> str:
    return "".join(part.capitalize() for part in key.split("_"))


def render_type(schema: dict[str, Any], name: str, definitions: list[str]) -> str:
    if "const" in schema:
        return f"Literal[{schema['const']!r}]"
    if "enum" in schema:
        return "Literal[" + ", ".join(json.dumps(value) for value in schema["enum"]) + "]"
    if schema["type"] == "array":
        item = render_type(schema["items"], name + "Item", definitions)
        return f"list[{item}]"
    if schema["type"] != "object":
        return PRIMITIVES[schema["type"]]

    properties = schema["properties"]
    field_types = {
        key: render_type(value, name + type_name(key), definitions)
        for key, value in properties.items()
    }
    required = set(schema["required"])
    if "oneOf" not in schema:
        define_object(name, field_types, required, set(), definitions)
        return name

    variants = [branch["required"] for branch in schema["oneOf"]]
    if not all(len(branch) == 1 and branch[0] in properties for branch in variants):
        raise ValueError(f"{name}: expected one required property per oneOf branch")
    exclusive = {branch[0] for branch in variants}
    members = []
    for field in (key for key in properties if key in exclusive):
        variant = name + "With" + type_name(field)
        define_object(variant, field_types, required | {field}, exclusive - {field}, definitions)
        members.append(variant)
    definitions.append(f"type {name} = (\n    " + " | ".join(members) + "\n)")
    return name


def define_object(
    name: str,
    fields: dict[str, str],
    required: set[str],
    excluded: set[str],
    definitions: list[str],
) -> None:
    lines = [f"class {name}(TypedDict):"]
    for key, annotation in fields.items():
        if key in excluded:
            annotation = "NotRequired[Never]"
        elif key not in required:
            annotation = f"NotRequired[{annotation}]"
        lines.append(f"    {key}: {annotation}")
    definitions.append("\n".join(lines if fields else [*lines, "    pass"]))


def generate() -> str:
    contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
    names: list[str] = []
    definitions: list[str] = []
    for tool in contract["tools"]:
        name = tool["name"]
        if name in names:
            raise ValueError(f"Duplicate MCP tool {name}")
        names.append(name)
        for key, suffix in (("inputSchema", "Arguments"), ("outputSchema", "Result")):
            schema = tool[key]
            Draft202012Validator.check_schema(schema)
            render_type(schema, type_name(name) + suffix, definitions)
    names_literal = "\n".join(f'    "{name}",' for name in names)
    instructions = contract["instructions"]
    declarations = [
        '"""Generated from schemas/mcp-tools.json by infra/scripts/generate_mcp_types.py."""',
        "from typing import Literal, Never, NotRequired, TypedDict",
        f"CONTRACT_VERSION = {contract['contractVersion']}\n"
        f"SERVER_INSTRUCTIONS = (\n    {json.dumps(instructions)}\n)",
        f"type ToolName = Literal[\n{names_literal}\n]",
    ]
    return "\n\n".join(declarations) + "\n\n\n" + "\n\n\n".join(definitions) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if committed types are stale")
    args = parser.parse_args()
    generated = generate()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != generated:
            print(
                "MCP types are stale. Run python infra/scripts/generate_mcp_types.py",
                file=sys.stderr,
            )
            return 1
    else:
        OUTPUT.write_text(generated, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
