"""Secret-bearing project names must stay out of MCP metadata results."""

from pathlib import Path
from time import monotonic

import pytest
from test_file_broker import make_broker


@pytest.mark.parametrize(
    "name", ["password=SA66_FIXTURE_ONLY", "token=SA66_FIXTURE_ONLY", "ghp_SA66FIXTUREONLYTOKEN"]
)
def test_list_omits_secret_bearing_names_and_paths_are_declined(tmp_path: Path, name: str) -> None:
    broker, policy, copied = make_broker(tmp_path)
    (broker.root.path / name).write_text("public text", encoding="utf-8")
    (broker.root.path / "public.txt").write_text("public text", encoding="utf-8")
    listing = broker.prepare("file.list", {"path": "."}, policy, monotonic() + 5)
    assert listing.result == {"entries": [{"name": "public.txt", "type": "file"}]}
    for kind in ("file.request", "file.list"):
        denied = broker.prepare(kind, {"path": name}, policy, monotonic() + 5)
        assert not denied.decision.allow and denied.metadata["reason"] == "secret_path"
    denied = broker.prepare(
        "file.submit",
        {
            "path": name,
            "base_hash": "0" * 64,
            "container_path": "/workspace/output",
        },
        policy,
        monotonic() + 5,
        content=b"replacement",
    )
    assert not denied.decision.allow and denied.metadata["reason"] == "secret_path"
    assert not copied


def test_secret_bearing_parent_directory_is_hidden_and_unopenable(tmp_path: Path) -> None:
    broker, policy, _ = make_broker(tmp_path)
    name = "password=SA66_FIXTURE_ONLY"
    folder = broker.root.path / name
    folder.mkdir()
    (folder / "public.txt").write_text("public text", encoding="utf-8")
    listing = broker.prepare("file.list", {"path": "."}, policy, monotonic() + 5)
    assert listing.result == {"entries": []}
    denied = broker.prepare("file.request", {"path": name + "/public.txt"}, policy, monotonic() + 5)
    assert not denied.decision.allow and denied.metadata["reason"] == "secret_path"
