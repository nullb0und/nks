"""Conservative hard-deny checks for bounded script content."""

import re

_MAX_SCRIPT_BYTES = 256 * 1024
_MAX_LINE_BYTES = 8 * 1024
_WORD = re.compile(r"[a-z0-9_./+-]+", re.IGNORECASE)
_SECRET_MARKERS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".netrc",
    ".npmrc",
    ".pypirc",
)
_ENV_FILE = re.compile(r"\.env(?:\.[^/]+)?\Z", re.IGNORECASE)
_CREDENTIALS_FILE = re.compile(r"credentials(?:\.[^/]+)?\Z", re.IGNORECASE)
_DOWNLOADERS = frozenset({"curl", "wget"})
_SHELLS = frozenset({"sh", "bash"})
_DECODERS = frozenset({"gzip", "gunzip", "xz", "unxz", "zstd", "unzstd", "bunzip2"})


def _tokens(line: str) -> list[str]:
    return [match.group(0).casefold() for match in _WORD.finditer(line)]


def _basename(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def _decode_command(tokens: list[str]) -> bool:
    values = set(tokens)
    if "base64" in values and ({"-d", "--decode"} & values):
        return True
    if "openssl" in values and ({"base64", "enc"} & values) and ({"-d", "--decode"} & values):
        return True
    if values & _DECODERS:
        return True
    return bool(values & {"python", "python2", "python3"}) and bool(
        values & {"b64decode", "urlsafe_b64decode"}
    )


def _pipeline_denied(line: str) -> bool:
    if "|" not in line:
        return False
    parts = line.split("|")
    token_parts = [_tokens(part) for part in parts]
    shell_after = [False] * len(parts)
    saw_shell = False
    for index in range(len(parts) - 1, -1, -1):
        saw_shell |= bool({_basename(token) for token in token_parts[index]} & _SHELLS)
        shell_after[index] = saw_shell
    for index, tokens in enumerate(token_parts[:-1]):
        basenames = {_basename(token) for token in tokens}
        if shell_after[index + 1] and basenames & _DOWNLOADERS:
            return True
        if shell_after[index + 1] and _decode_command(tokens):
            return True
    return False


def _system_write_denied(line: str, tokens: list[str]) -> bool:
    normalized = line.replace("\\", "/").casefold()
    system_roots = ("/etc", "/usr", "/boot", "/bin", "/sbin", "/proc", "/sys", "/dev")
    if not any(
        token == root or token.startswith(root + "/") for token in tokens for root in system_roots
    ):
        return False
    basenames = {_basename(token) for token in tokens}
    if ">" in normalized or basenames & {"tee", "cp", "mv", "install"}:
        return True
    if "sed" in basenames and any(token == "-i" or token.startswith("-i.") for token in tokens):
        return True
    if any(token == "open" or token.endswith(".open") for token in tokens):
        return True
    return any(
        token.rsplit(".", 1)[-1]
        in {
            "write_text",
            "write_bytes",
            "writefile",
            "writefilesync",
            "appendfile",
            "appendfilesync",
        }
        for token in basenames
    )


def _line_denied(line: str) -> bool:
    normalized = line.replace("\\", "/").casefold()
    if any(marker in normalized for marker in _SECRET_MARKERS):
        return True
    tokens = _tokens(normalized)
    if any(
        _ENV_FILE.fullmatch(component) or _CREDENTIALS_FILE.fullmatch(component)
        for token in tokens
        for component in token.split("/")
    ):
        return True
    return _pipeline_denied(normalized) or _system_write_denied(normalized, tokens)


def scan_script(script: object) -> bool:
    """Return true only when bounded UTF-8 script text has no hard-deny pattern."""
    try:
        if not isinstance(script, str):
            return False
        encoded = script.encode("utf-8", errors="strict")
        if len(encoded) > _MAX_SCRIPT_BYTES:
            return False
        for line in script.splitlines():
            if len(line.encode("utf-8", errors="strict")) > _MAX_LINE_BYTES:
                return False
            if _line_denied(line):
                return False
        return True
    except Exception:
        return False
