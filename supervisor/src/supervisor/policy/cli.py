"""Command line validation: ``sa-policy validate <file>``."""

import argparse
import sys
from pathlib import Path

from .loader import PolicyFileError, load_policy_file


def main() -> None:
    parser = argparse.ArgumentParser(prog="sa-policy")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate")
    validate.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        result = load_policy_file(args.file)
    except PolicyFileError as error:
        for diagnostic in error.diagnostics:
            level = "warning" if diagnostic.severity == "warning" else "error"
            print(
                f"{diagnostic.file}:{diagnostic.line}:{diagnostic.column}: {level}: "
                f"{diagnostic.message}",
                file=sys.stderr,
            )
        raise SystemExit(1) from None
    except OSError as error:
        print(
            f"{args.file}:1:1: error: {error.strerror or 'Unable to read policy file'}",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    for diagnostic in result.warnings:
        print(
            f"{diagnostic.file}:{diagnostic.line}:{diagnostic.column}: warning: "
            f"{diagnostic.message}",
            file=sys.stderr,
        )
    print(f"OK {result.policy_hash}")


if __name__ == "__main__":
    main()
