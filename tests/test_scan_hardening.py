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
