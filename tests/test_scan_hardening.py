"""Regression tests for hardening fixes. Every string here is inert test data."""

from pathlib import Path

import pytest

from jev_scan.policy import Policy, PolicyError, load_policy

REPO = Path(__file__).resolve().parents[1]


def test_server_launch_keeps_the_project_folder_off_sys_path():
    mod = (REPO / "claude-mod/jev-scan/hooks/register.tsx").read_text(encoding="utf-8")
    assert "[python, '-P', '-m', 'jev_scan', 'serve']" in mod


def test_policy_with_bom_loads_and_utf16_is_a_policy_error(tmp_path):
    f = tmp_path / "p.toml"
    f.write_bytes("monitor = true\n".encode("utf-8-sig"))
    assert load_policy(f).monitor is True
    f.write_bytes("monitor = true\n".encode("utf-16"))
    with pytest.raises(PolicyError, match="UTF-8"):
        load_policy(f)


@pytest.mark.parametrize(
    "name", ["docs/INJECTION_SCANNER.md", "tests/test_scan_x.py", "src/jev_scan/data/threats.toml"]
)
def test_built_in_allowlist_is_anchored_to_the_toolkit_checkout(tmp_path, name):
    policy = Policy()
    assert policy.path_allowed(str(REPO / name))
    # the same name in another project is scanned, whatever folder the server was started in
    assert not policy.path_allowed(str(tmp_path / name), root=str(tmp_path))
    assert not policy.path_allowed(name, root=str(tmp_path))
    assert not Policy(toolkit_root=None).path_allowed(str(REPO / name), root=str(REPO))


def test_paths_the_user_added_still_apply_to_the_server_root(tmp_path):
    f = tmp_path / "p.toml"
    f.write_text('[allow]\npaths = ["notes/*"]\n', encoding="utf-8")
    assert load_policy(f).path_allowed(str(tmp_path / "notes" / "a.md"), root=str(tmp_path))
