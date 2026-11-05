from __future__ import annotations

from pathlib import Path

import pytest
from supervisor.policy import PolicySet
from supervisor.policy.holder import PolicyHolder, PolicySnapshot
from supervisor.policy.locations import PolicyLocationError, PolicyLocations


def put(path: Path, text: str = "policy") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_user_policy_wins_over_preset_and_listing_is_effective(tmp_path: Path) -> None:
    locations = PolicyLocations(tmp_path / "data", tmp_path / "app" / "presets")
    user = put(locations.user_dir / "balanced.yaml", "user")
    put(locations.presets_dir / "balanced.yaml", "preset")
    put(locations.presets_dir / "strict.yaml")

    assert locations.resolve_policy("balanced") == user.resolve()
    assert [(item.name, item.source) for item in locations.list_policies()] == [
        ("balanced", "user"),
        ("strict", "preset"),
    ]


def test_unknown_names_bad_names_and_yml_are_rejected(tmp_path: Path) -> None:
    locations = PolicyLocations(tmp_path / "data", tmp_path / "presets")
    put(locations.user_dir / "ignored.yml")
    with pytest.raises(PolicyLocationError, match="Unknown policy name"):
        locations.resolve_policy("missing")
    assert locations.list_policies() == ()
    for name in ("..", "../escape", "folder/name", r"folder\name", "UPPER", "/absolute"):
        with pytest.raises(PolicyLocationError):
            locations.resolve_policy(name)


def test_explicit_paths_require_opt_in(tmp_path: Path) -> None:
    path = put(tmp_path / "outside.yaml")
    locations = PolicyLocations(tmp_path / "data", tmp_path / "presets")
    with pytest.raises(PolicyLocationError, match="Explicit"):
        locations.resolve_policy(path)
    assert locations.resolve_policy(path, allow_explicit_path=True) == path.resolve()


def test_symlink_escape_is_rejected(tmp_path: Path) -> None:
    locations = PolicyLocations(tmp_path / "data", tmp_path / "presets")
    outside = put(tmp_path / "outside.yaml")
    link = locations.user_dir / "escape.yaml"
    link.parent.mkdir(parents=True)
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available on this platform")
    with pytest.raises(PolicyLocationError, match="escapes"):
        locations.resolve_policy("escape")
    assert locations.list_policies() == ()


def test_loading_preset_does_not_modify_shipped_directory(tmp_path: Path) -> None:
    from supervisor.policy import load_policy_file

    locations = PolicyLocations(tmp_path / "data", tmp_path / "app" / "presets")
    preset = put(
        locations.presets_dir / "balanced.yaml",
        "version: 1\npreset: balanced\nhard_deny: []\nallow: []\n"
        "host_tools: {default: deny, allow: []}\ndefault: deny\n",
    )
    before = (preset.read_bytes(), preset.stat().st_mtime_ns)
    load_policy_file(locations.resolve_policy("balanced"))
    assert (preset.read_bytes(), preset.stat().st_mtime_ns) == before


def _snapshot(name: str, digest: str) -> PolicySnapshot:
    return PolicySnapshot(PolicySet(), digest, name, None)


def test_holder_get_swap_and_previously_returned_snapshot_is_unchanged() -> None:
    old = _snapshot("old", "a" * 64)
    new = _snapshot("new", "b" * 64)
    holder = PolicyHolder(old)
    before = holder.get()
    holder.swap(new)
    assert before is old
    assert (before.source_name, before.policy_hash) == ("old", "a" * 64)
    assert holder.get() is new


def test_concurrent_readers_observe_complete_snapshots() -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    old = _snapshot("old", "a" * 64)
    new = _snapshot("new", "b" * 64)
    holder = PolicyHolder(old)
    barrier = Barrier(5)

    def writer() -> None:
        barrier.wait()
        for index in range(5000):
            holder.swap(new if index % 2 else old)

    def reader() -> None:
        barrier.wait()
        for _ in range(5000):
            value = holder.get()
            assert (value.source_name, value.policy_hash) in {
                ("old", "a" * 64),
                ("new", "b" * 64),
            }
            assert value.policy_set is old.policy_set or value.policy_set is new.policy_set

    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(writer), *(pool.submit(reader) for _ in range(4))]
        for future in futures:
            future.result()
