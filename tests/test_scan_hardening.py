"""Regression tests for hardening fixes. Every string here is inert test data."""

from pathlib import Path

import pytest

from jev_scan.policy import Policy, PolicyError, load_policy

REPO = Path(__file__).resolve().parents[1]


def test_server_launch_keeps_the_project_folder_off_sys_path():
    mod = (REPO / "claude-mod/jev-scan/hooks/register.tsx").read_text(encoding="utf-8")
    assert "[python, '-P', '-m', 'jev_scan', 'serve']" in mod
