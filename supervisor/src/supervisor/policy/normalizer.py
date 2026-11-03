"""Bounded, non-executing shell normalization using the Bash concrete syntax tree."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from time import monotonic

import tree_sitter_bash
from tree_sitter import Language, Node, Parser

_LANGUAGE = Language(tree_sitter_bash.language())
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh"})
_INLINE = {"python": "-c", "python3": "-c", "node": "-e", "perl": "-e"}
_GROUPS = {"program", "list", "pipeline", "subshell", "compound_statement"}
_SUBSTITUTIONS = {"command_substitution", "process_substitution"}


@dataclass(frozen=True)
class Redirect:
    operator: str
    target: str
    heredoc: str | None = None


@dataclass(frozen=True)
class SimpleCommand:
    argv: tuple[str, ...]
    redirects: tuple[Redirect, ...]
    env_assignments: tuple[tuple[str, str], ...]
    background: bool
    depth: int
    span: tuple[int, int]
    inline_code: str | None = None


@dataclass(frozen=True)
class ParseResult:
    commands: tuple[SimpleCommand, ...]
    has_substitution: bool = False
    has_eval: bool = False
    pipe_to_shell: bool = False
    has_heredoc: bool = False
    has_unresolved_var: bool = False
    has_dynamic_word: bool = False
    has_pipeline: bool = False
    has_group: bool = False


@dataclass(frozen=True)
class Unparseable:
    reason: str


class _Rejected(ValueError):
    pass


def _text(node: Node) -> str:
    return (node.text or b"").decode("utf-8")


def _ansi(value: str) -> str:
    result = bytearray()
    i = 0
    escapes = {
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "E": "\x1b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "\\": "\\",
        "'": "'",
        '"': '"',
        "?": "?",
    }
    while i < len(value):
        char = value[i]
        i += 1
        if char != "\\":
            result.extend(char.encode())
            continue
        char = value[i]
        i += 1
        if char in escapes:
            result.extend(escapes[char].encode())
            continue
        if char in "xuU":
            digits = ""
            for _ in range({"x": 2, "u": 4, "U": 8}[char]):
                if i == len(value) or value[i] not in "0123456789abcdefABCDEF":
                    break
                digits += value[i]
                i += 1
            number = int(digits, 16)
            result.extend(bytes([number]) if char == "x" else chr(number).encode())
        elif char in "01234567":
            digits = char
            while len(digits) < 3 and i < len(value) and value[i] in "01234567":
                digits += value[i]
                i += 1
            result.append(int(digits, 8) % 256)
        else:
            raise _Rejected("unsupported ANSI-C escape")
    decoded = result.decode()
    if "\0" in decoded:
        raise _Rejected("NUL in ANSI-C word")
    return decoded


def _unescape(value: str, quoted: bool) -> str:
    result = []
    i = 0
    while i < len(value):
        char = value[i]
        i += 1
        if char == "\\" and i < len(value):
            following = value[i]
            if not quoted or following in '\\"$\x60\n':
                i += 1
                if following != "\n":
                    result.append(following)
                continue
        result.append(char)
    return "".join(result)


class _Normalizer:
    def __init__(self, binaries: Mapping[str, str] | None):
        self.binaries = binaries
        self.deadline = monotonic() + 0.05
        self.commands: list[SimpleCommand] = []
        self.flags: set[str] = set()

    def check(self, depth: int) -> None:
        if depth > 8:
            raise _Rejected("nesting limit")
        if monotonic() >= self.deadline:
            raise _Rejected("time limit")

    def parse(
        self,
        data: bytes,
        depth: int,
        variables: dict[str, str],
        span: tuple[int, int] | None = None,
        background: bool = False,
    ) -> None:
        self.check(depth)
        # The Bash scanner calls C isdigit on Unicode lookahead when scanning
        # brace ranges. Its argument must fit in an unsigned byte.
        if any(ord(char) > 255 for char in data.decode("utf-8")):
            raise _Rejected("character outside native scanner range")
        parser = Parser(_LANGUAGE)
        # Callback input enables the native parser's progress callback.
        tree = parser.parse(
            lambda offset, _: data[offset : offset + 4096],
            progress_callback=lambda *_: monotonic() >= self.deadline,
        )
        self.check(depth)
        if tree is None or tree.root_node.has_error:
            raise _Rejected("invalid shell syntax")
        self.walk(tree.root_node, depth, variables, background=background, span=span)

    def word(
        self,
        node: Node,
        depth: int,
        variables: dict[str, str],
        quoted: bool = False,
        command: bool = False,
        span: tuple[int, int] | None = None,
    ) -> str:
        self.check(depth)
        kind, raw = node.type, _text(node)
        if kind == "concatenation" and raw == "{}" and not command:
            return raw
        if kind in {"command_name", "concatenation", "string"}:
            return "".join(
                self.word(child, depth + 1, variables, quoted or kind == "string", command, span)
                for child in node.named_children
            )
        if kind == "raw_string":
            return raw[1:-1]
        if kind == "ansi_c_string":
            return _ansi(raw[2:-1])
        if kind in {"simple_expansion", "expansion"}:
            name = raw[2:-1] if raw.startswith("${") else raw[1:]
            value = variables.get(name)
            if (
                name == "IFS"
                or value is None
                or (not quoted and any(c in " \t\n*?[" for c in value))
            ):
                self.flags.add("has_unresolved_var")
                if command:
                    raise _Rejected("unresolved command expansion")
                return raw
            return value
        if kind in _SUBSTITUTIONS:
            self.flags.add("has_substitution")
            if command:
                raise _Rejected("dynamic command substitution")
            for child in node.named_children:
                self.walk(child, depth + 1, variables.copy(), span=span)
            return raw
        if kind in {"word", "number", "string_content", "regex"}:
            if not quoted and any(c in "*?[{}~" for c in raw):
                if raw != "{}":
                    self.flags.add("has_dynamic_word")
                if command:
                    raise _Rejected("dynamic command word")
            return _unescape(raw, quoted)
        raise _Rejected("unsupported shell word")

    def assignment(
        self, node: Node, depth: int, variables: dict[str, str], span: tuple[int, int] | None
    ) -> tuple[str, str]:
        name, separator, raw = _text(node).partition("=")
        if not separator or not name.isascii() or not name.isidentifier():
            raise _Rejected("unsupported assignment")
        value = node.child_by_field_name("value")
        if value is None and raw:
            raise _Rejected("unsupported assignment value")
        # Dynamic values remain unknown for any subsequent command-position expansion.
        previous_flags = self.flags.copy()
        self.flags.clear()
        try:
            normalized = self.word(value, depth, variables, True, span=span) if value else ""
            if self.flags:
                variables.pop(name, None)
            else:
                variables[name] = normalized
            return name, normalized
        finally:
            self.flags.update(previous_flags)

    def redirect(
        self, node: Node, depth: int, variables: dict[str, str], span: tuple[int, int] | None
    ) -> Redirect:
        if node.type == "heredoc_redirect":
            self.flags.add("has_heredoc")
            body = next((n for n in node.named_children if n.type == "heredoc_body"), None)
            start = next((n for n in node.named_children if n.type == "heredoc_start"), None)
            if start is None:
                raise _Rejected("invalid heredoc")
            if body:
                for child in body.named_children:
                    self.word(child, depth + 1, variables, True, span=span)
            return Redirect(
                "<<-" if _text(node).startswith("<<-") else "<<",
                _text(start),
                _text(body) if body else "",
            )
        if node.type == "herestring_redirect":
            return Redirect("<<<", self.word(node.named_children[-1], depth, variables, span=span))
        destination = node.child_by_field_name("destination")
        if node.type != "file_redirect" or destination is None:
            raise _Rejected("unsupported redirect")
        operator = _text(node).encode()[: destination.start_byte - node.start_byte].decode().strip()
        return Redirect(operator, self.word(destination, depth, variables, span=span))

    def emit(
        self,
        argv: tuple[str, ...],
        redirects: tuple[Redirect, ...],
        assignments: tuple[tuple[str, str], ...],
        background: bool,
        depth: int,
        span: tuple[int, int],
        variables: dict[str, str],
    ) -> None:
        self.check(depth)
        if len(self.commands) >= 1024:
            raise _Rejected("command count limit")
        if not argv:
            self.commands.append(
                SimpleCommand(argv, redirects, assignments, background, depth, span)
            )
            return
        binary = argv[0]
        if not binary or any(ord(c) < 32 or c in "*?[" for c in binary):
            raise _Rejected("invalid command word")
        name = binary.rsplit("/", 1)[-1]
        if name in _SHELLS | _INLINE.keys() and any(item.heredoc is not None for item in redirects):
            self.flags.add("pipe_to_shell")
        if self.binaries is not None and not binary.startswith("/"):
            resolved = self.binaries.get(binary)
            if not resolved or not resolved.startswith("/") or PurePosixPath(resolved).name != name:
                raise _Rejected("binary missing from trusted PATH")
            argv = (resolved, *argv[1:])
        args = argv[1:]
        inline = None
        if name in _INLINE and _INLINE[name] in args:
            index = args.index(_INLINE[name])
            if index + 1 >= len(args):
                raise _Rejected("missing inline code")
            inline = args[index + 1]
        self.commands.append(
            SimpleCommand(argv, redirects, assignments, background, depth, span, inline)
        )
        inner: Sequence[str] = ()
        if name in _SHELLS and args:
            if args[0] == "-c" and len(args) >= 2:
                self.parse(args[1].encode(), depth + 1, {}, span, background)
            elif args[0].startswith("-") and args[0] != "-":
                raise _Rejected("unsupported shell option")
        elif name == "eval":
            self.flags.add("has_eval")
            if args:
                self.parse(" ".join(args).encode(), depth + 1, variables.copy(), span, background)
        elif name in {"source", "."}:
            raise _Rejected("external sourced script")
        elif name in {"sudo", "env", "nice", "nohup", "timeout", "xargs", "exec", "command"}:
            inner = _wrapper_args(name, args)
        elif name == "find":
            for index, arg in enumerate(args):
                if arg in {"-exec", "-execdir", "-ok", "-okdir"}:
                    # find replaces placeholders and may batch additional arguments.
                    self.flags.add("has_dynamic_word")
                    end = next(
                        (j for j in range(index + 1, len(args)) if args[j] in {";", "+"}), None
                    )
                    if end is None or end == index + 1:
                        raise _Rejected("invalid find action")
                    self.emit(args[index + 1 : end], (), (), background, depth + 1, span, variables)
        if inner:
            self.emit(tuple(inner), (), (), background, depth + 1, span, variables)

    def walk(
        self,
        node: Node,
        depth: int,
        variables: dict[str, str],
        redirects: tuple[Redirect, ...] = (),
        background: bool = False,
        span: tuple[int, int] | None = None,
    ) -> None:
        self.check(depth)
        kind = node.type
        if kind == "comment":
            return
        if kind in _GROUPS:
            if kind == "pipeline":
                self.flags.add("has_pipeline")
            if kind in {"list", "pipeline", "subshell"} or background:
                variables = variables.copy()
            if kind == "subshell":
                self.flags.add("has_group")
            if kind == "compound_statement":
                self.flags.add("has_group")
            members = (child for child in node.named_children if child.type != "comment")
            for index, child in enumerate(members):
                sibling = child.next_sibling
                start = len(self.commands)
                if kind == "list":
                    # An earlier branch may have changed the value or skipped an assignment.
                    scoped = {}
                else:
                    scoped = variables.copy() if kind == "pipeline" else variables
                self.walk(
                    child,
                    depth + (kind in {"subshell", "compound_statement"}),
                    scoped,
                    redirects,
                    background or bool(sibling and sibling.type == "&"),
                    span,
                )
                if (
                    kind == "pipeline"
                    and index > 0
                    and any(
                        command.argv
                        and PurePosixPath(command.argv[0]).name in _SHELLS | _INLINE.keys()
                        for command in self.commands[start:]
                    )
                ):
                    self.flags.add("pipe_to_shell")
            if kind in {"list", "pipeline", "compound_statement"}:
                # A conditional, pipeline or group can change subsequent expansion state.
                variables.clear()
            return
        location = span or (node.start_byte, node.end_byte)
        if kind == "redirected_statement":
            body = node.child_by_field_name("body")
            pipelines = []
            for child in node.children_by_field_name("redirect"):
                redirects += (self.redirect(child, depth, variables, span),)
                if child.type == "heredoc_redirect":
                    for part in child.named_children:
                        if part.type == "pipeline":
                            pipelines.append(part)
            if body:
                self.walk(body, depth, variables, redirects, background, span)
            else:
                self.emit((), redirects, (), background, depth, location, variables)
            for pipeline in pipelines:
                start = len(self.commands)
                self.walk(pipeline, depth + 1, variables.copy(), span=span)
                if any(
                    item.argv and PurePosixPath(item.argv[0]).name in _SHELLS | _INLINE.keys()
                    for item in self.commands[start:]
                ):
                    self.flags.add("pipe_to_shell")
            return
        if kind in {"variable_assignment", "variable_assignments"}:
            target = variables.copy() if background or redirects else variables
            nodes = [node] if kind == "variable_assignment" else node.named_children
            assignments = tuple(self.assignment(child, depth, target, span) for child in nodes)
            if redirects and not background:
                variables.clear()
            self.emit((), redirects, assignments, background, depth, location, variables)
            return
        if kind != "command":
            raise _Rejected("unsupported shell construct")
        name = node.child_by_field_name("name")
        if name is None:
            raise _Rejected("missing command name")
        assignment_nodes = [n for n in node.named_children if n.type == "variable_assignment"]
        args = node.children_by_field_name("argument")
        redirection_nodes = node.children_by_field_name("redirect")
        if any(
            n not in [name, *assignment_nodes, *args, *redirection_nodes]
            for n in node.named_children
        ):
            raise _Rejected("unsupported command component")
        local = variables.copy()
        assignments = tuple(self.assignment(n, depth, local, span) for n in assignment_nodes)
        argv = (
            self.word(name, depth, variables, command=True, span=span),
            *(self.word(n, depth, variables, span=span) for n in args),
        )
        redirects += tuple(self.redirect(n, depth, variables, span) for n in redirection_nodes)
        self.emit(argv, redirects, assignments, background, depth, location, variables)
        # Commands can alter shell state (including through builtins). Forget known values.
        variables.clear()


def _wrapper_args(name: str, args: tuple[str, ...]) -> tuple[str, ...]:
    options = {
        "sudo": {"-u", "-g", "--user", "--group"},
        "env": {"-u", "--unset"},
        "nice": {"-n", "--adjustment"},
        "timeout": {"-k", "--kill-after", "-s", "--signal"},
        "xargs": {"-n", "-P", "-I", "-L", "-s"},
    }
    switches = {
        "sudo": {"-n", "-H", "-E"},
        "env": {"-i"},
        "xargs": {"-0", "-r", "-t"},
        "timeout": {"--foreground", "--preserve-status", "--verbose"},
    }
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            index += 1
            break
        if arg in options.get(name, set()):
            index += 2
        elif arg in switches.get(name, set()) or (name == "env" and "=" in arg):
            index += 1
        elif arg.startswith("-"):
            raise _Rejected("unsupported wrapper option")
        else:
            break
    if name == "timeout":
        index += 1
    if index >= len(args):
        if name == "xargs":
            return ("echo",)
        raise _Rejected("missing wrapped command")
    return args[index:]


def normalize_command(
    command: str, shell: str = "sh", *, binaries: Mapping[str, str] | None = None
) -> ParseResult | Unparseable:
    """Resolve using a trusted guest PATH index when supplied, without host filesystem lookup.

    Spans are UTF-8 byte offsets. Decoded nested scripts inherit their containing command span.
    Parse results are inspection data. Dynamic effects require separate enforcement.
    """
    try:
        if shell not in {"sh", "bash"} or not isinstance(command, str) or len(command) > 65536:
            return Unparseable("unsupported shell or input length")
        data = command.encode()
        if len(data) > 65536 or b"\0" in data or b"\r" in data or b"\\\n" in data:
            return Unparseable("invalid input or byte length")
        normalizer = _Normalizer(binaries)
        normalizer.parse(data, 0, {})
        normalizer.check(0)
        if not normalizer.commands:
            return Unparseable("no commands")
        flags = normalizer.flags
        return ParseResult(
            tuple(normalizer.commands),
            has_substitution="has_substitution" in flags,
            has_eval="has_eval" in flags,
            pipe_to_shell="pipe_to_shell" in flags,
            has_heredoc="has_heredoc" in flags,
            has_unresolved_var="has_unresolved_var" in flags,
            has_dynamic_word="has_dynamic_word" in flags,
            has_pipeline="has_pipeline" in flags,
            has_group="has_group" in flags,
        )
    except Exception as error:
        return Unparseable(str(error) if isinstance(error, _Rejected) else "invalid shell input")
