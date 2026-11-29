"""Outbound private-key redaction keeps original offsets and preview boundaries."""

from typing import Any

import pytest
from supervisor.mcp_output import command_result
from supervisor.mcp_read import _page
from supervisor.secret_filter import REDACTION, filter_secrets

PRIVATE_KEY_START = "-----BEGIN PRIVATE " + "KEY-----"


@pytest.mark.parametrize(
    "label",
    [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
        "SSH2 ENCRYPTED PRIVATE KEY",
    ],
)
def test_complete_and_unterminated_private_keys(label: str) -> None:
    # Inert markers exercise format recognition without storing real key material.
    key = f"-----BEGIN {label}-----\nSA66_DUMMY_ONLY\n-----END {label}-----"
    prefix = "public introduction\n"
    suffix = "\npublic footer"
    filtered = filter_secrets(prefix + key + suffix)
    assert filtered.text == prefix + REDACTION + suffix
    assert list(filtered.spans) == [(len(prefix), len(prefix + key))]
    partial = f"-----BEGIN {label}-----\nSA66_DUMMY_ONLY\nmore key material"
    filtered = filter_secrets(prefix + partial)
    assert filtered.text == prefix + REDACTION
    assert list(filtered.spans) == [(len(prefix), len(prefix + partial))]


def test_orphan_end_key_masks_the_leading_preview_fragment() -> None:
    fragment = "DUMMY_LINE_ONE\nDUMMY_LINE_TWO\n-----END PRIVATE KEY-----"
    filtered = filter_secrets(fragment + "\npublic footer")
    assert filtered.text == REDACTION + "\npublic footer"
    assert list(filtered.spans) == [(0, len(fragment))]


def test_merged_ranges_hide_overlapping_token_and_key_fragments() -> None:
    text = "password=fixture\nDUMMY\n-----END PRIVATE KEY-----\npublic token=anotherfixture"
    filtered = filter_secrets(text)
    assert filtered.text == REDACTION + "\npublic " + REDACTION
    ranges = list(filtered.spans)
    assert ranges[0] == (0, text.index("\npublic"))
    assert ranges[1] == (text.index("token="), len(text))


def test_read_offset_inside_pem_body_masks_the_entire_page_intersection() -> None:
    text = f"π\n{PRIVATE_KEY_START}\nSA66_DUMMY_BODY\n-----END PRIVATE KEY-----\npublic"
    data = text.encode()
    offset = data.index(b"SA66_DUMMY_BODY") + 5
    result, evidence = _page(data, offset, 7)
    assert result["content"] == REDACTION
    assert result["next_offset"] == offset + 7
    assert not result["eof"] and evidence["redacted"]


def test_truncated_command_masks_both_pem_head_and_orphan_tail() -> None:
    head = f"public head\n{PRIVATE_KEY_START}\nDUMMY_HEAD_FRAGMENT"
    tail = "DUMMY_TAIL_FRAGMENT\nDUMMY_REMAINING_LINE\n-----END PRIVATE KEY-----\npublic footer"
    reply: dict[str, Any] = {
        "stdout": head + tail,
        "stderr": "",
        "exit_code": 0,
        "truncated": True,
        "log_path": "/workspace/.sa/logs/fixture.txt",
        "preview_cuts": {
            "stdout": {
                "preview_cut": True,
                "capture_end_clipped": False,
                "head_tail_join_utf8_byte_offset": len(head.encode()),
            },
            "stderr": {
                "preview_cut": False,
                "capture_end_clipped": False,
                "head_tail_join_utf8_byte_offset": None,
            },
        },
    }
    result, evidence = command_result(reply)
    assert "DUMMY" not in result["stdout"]
    assert "PRIVATE KEY" not in result["stdout"]
    assert "public head" in result["stdout"] and "public footer" in result["stdout"]
    assert evidence["redacted"] and result["truncated"]


def test_command_capture_clipped_inside_key_is_redacted_to_its_end() -> None:
    text = f"public\n{PRIVATE_KEY_START}\nDUMMY_LINE\nPARTIAL_LINE"
    result, evidence = command_result(
        {
            "stdout": text,
            "stderr": "",
            "exit_code": 0,
            "truncated": True,
            "log_path": "/workspace/.sa/logs/fixture.txt",
            "preview_cuts": {
                "stdout": {
                    "preview_cut": False,
                    "capture_end_clipped": True,
                    "head_tail_join_utf8_byte_offset": None,
                },
                "stderr": {
                    "preview_cut": False,
                    "capture_end_clipped": False,
                    "head_tail_join_utf8_byte_offset": None,
                },
            },
        }
    )
    assert result["stdout"] == "public\n" + REDACTION
    assert evidence["redacted"]


@pytest.mark.parametrize(
    "scheme",
    [
        "http",
        "https",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
    ],
)
@pytest.mark.parametrize("username", ["sa66_user", ""])
def test_credential_urls_keep_the_destination_and_mask_userinfo(scheme: str, username: str) -> None:
    credentials = username + ":SA66%40FIXTURE:ONLY"
    url = f"{scheme}://{credentials}@database.example.test:1234/path"
    filtered = filter_secrets(url)
    assert filtered.text == f"{scheme}://{REDACTION}@database.example.test:1234/path"
    first = len(scheme) + 3
    assert list(filtered.spans) == [(first, first + len(credentials))]
    data = url.encode()
    offset = data.index(b"SA66") + 3
    result, evidence = _page(data, offset, 8)
    assert result["content"] == REDACTION and result["next_offset"] == offset + 8
    assert evidence["redacted"]


def test_database_url_redaction_in_command_output() -> None:
    url = "postgresql://sa66_user:SA66_FIXTURE_ONLY@localhost/example"
    result, evidence = command_result(
        {
            "stdout": "connect " + url,
            "stderr": "",
            "exit_code": 0,
            "truncated": False,
            "log_path": "/workspace/.sa/logs/fixture.txt",
        }
    )
    assert result["stdout"] == "connect postgresql://[REDACTED]@localhost/example"
    assert evidence["redacted"]


def test_incomplete_url_at_capture_boundary_cannot_disclose_a_password_fragment() -> None:
    result, _ = command_result(
        {
            "stdout": "public\npostgresql://sa66_user:SA66_FIXTURE_FRAGMENT",
            "stderr": "",
            "exit_code": 0,
            "truncated": True,
            "log_path": "/workspace/.sa/logs/fixture.txt",
            "preview_cuts": {
                "stdout": {
                    "preview_cut": False,
                    "capture_end_clipped": True,
                    "head_tail_join_utf8_byte_offset": None,
                },
                "stderr": {
                    "preview_cut": False,
                    "capture_end_clipped": False,
                    "head_tail_join_utf8_byte_offset": None,
                },
            },
        }
    )
    assert "SA66_FIXTURE_FRAGMENT" not in result["stdout"]


def test_gitlab_personal_access_token_format_is_redacted() -> None:
    token = "glpat-" + "Sa66FixtureOnlyABCDE12345"
    filtered = filter_secrets("public " + token + " footer")
    assert filtered.text == "public " + REDACTION + " footer"
    assert list(filtered.spans) == [(7, 7 + len(token))]
