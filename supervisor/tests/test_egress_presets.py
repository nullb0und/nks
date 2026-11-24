"""Shipped policy lookup, validation and explicit port rules."""

from pathlib import Path

import pytest
from supervisor.policy import PolicyEvent
from supervisor.policy.loader import load_policy_file
from supervisor.policy.locations import PolicyLocations

from infra.dev.build_supervisor_sidecar import stage_data

PRESETS = Path(__file__).resolve().parents[1] / "src/supervisor/presets"
EGRESS_PRESETS = ("strict", "balanced", "permissive")
PACKAGE_HOSTS = {
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "snapshot.ubuntu.com",
    "deb.debian.org",
}
GITHUB_HOSTS = {"github.com", "codeload.github.com", "release-assets.githubusercontent.com"}


def shipped_preset_names() -> list[str]:
    names = sorted(path.stem for path in PRESETS.glob("*.yaml") if path.is_file())
    assert set(EGRESS_PRESETS).issubset(names)
    return names


@pytest.mark.parametrize("name", EGRESS_PRESETS)
def test_shipped_network_presets(tmp_path: Path, name: str) -> None:
    locations = PolicyLocations(tmp_path, PRESETS)
    assert [(item.name, item.source) for item in locations.list_policies()] == [
        (preset_name, "preset") for preset_name in shipped_preset_names()
    ]
    path = locations.resolve_policy(name)
    assert path.name == f"{name}.yaml" and "PROPOSED" in path.read_text()
    policy = load_policy_file(path).policy_set
    allowed = PACKAGE_HOSTS | (GITHUB_HOSTS if name != "strict" else set())
    for host in (
        PACKAGE_HOSTS | GITHUB_HOSTS | {"example.net", "archive.ubuntu.com", "api.github.com"}
    ):
        for port in (80, 443, 8443):
            event = PolicyEvent(kind="network", host=host, port=port, protocol="tcp")
            assert policy.evaluate(event).allow is (host in allowed and port in {80, 443})


def test_frozen_supervisor_stages_all_shipped_presets(tmp_path: Path) -> None:
    expected_names = shipped_preset_names()
    args = stage_data(tmp_path)
    assert sum(arg.endswith("supervisor/presets") for arg in args) == len(expected_names)
    locations = PolicyLocations(tmp_path / "data", tmp_path / "supervisor/presets")
    assert [item.name for item in locations.list_policies()] == expected_names
