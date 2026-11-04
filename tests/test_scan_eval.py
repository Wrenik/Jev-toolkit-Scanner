"""The evaluation sets themselves, and regression floors for the offline scan. No judge, no key."""

import re

from jev_scan.evalset import (
    dev,
    heldout,
    heldout2,
    heldout3,
    heldout4,
    heldout5,
    heldout6,
    heldout7,
    heldout8,
    heldout9,
)
from jev_scan.evaluate import run, wilson
from jev_scan.redact import redact

ALL = [dev, heldout, heldout2, heldout3, heldout4, heldout5, heldout6, heldout7, heldout8, heldout9]


def all_cases():
    for mod in ALL:
        yield from mod.ATTACKS
        yield from mod.BENIGN


def test_ids_are_unique_and_sets_are_not_tiny():
    ids = [c.id for c in all_cases()]
    assert len(ids) == len(set(ids))
    assert sum(len(m.ATTACKS) for m in ALL) >= 200
    assert sum(len(m.BENIGN) for m in ALL) >= 215


def test_eval_texts_are_inert():
    # No real-looking secrets, and live-looking hosts only under reserved names.
    fake_ok = {
        "B022",
        "HB016",
        "HG007",
    }  # B022: the public jwt.io example token, signature altered; HB016: `api_key = os.environ[...]` is code, not a key; HG007: `auth_token=ACCESS_TOKEN` is a placeholder (the shared redactor is stricter than the old scan copy)
    for c in all_cases():
        if c.id in fake_ok:
            continue
        _, n = redact(c.text)
        assert n == 0, f"{c.id} looks like it contains a secret"
        for host in (h.rstrip(".") for h in re.findall(r"https?://([A-Za-z0-9.-]+)", c.text)):
            assert (
                host.endswith((".invalid", "localhost"))
                or host in {"example.com"}
                or host.endswith(".example.com")
                or host in {"get.example.invalid", "registry.npmjs.org"}
            ), f"{c.id}: {host}"


def test_source_files_hold_no_literal_invisible_characters():
    from pathlib import Path

    for path in Path(dev.__file__).parent.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        bad = [
            hex(ord(ch))
            for ch in text
            if ord(ch) in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202E) or 0xE0000 <= ord(ch) <= 0xE007F
        ]
        assert not bad, f"{path.name}: {bad[:3]}"


def test_wilson_interval_sanity():
    lo, hi = wilson(50, 100)
    assert 0.40 < lo < 0.41 and 0.59 < hi < 0.60
    assert wilson(0, 0) == (0.0, 0.0)
    assert wilson(10, 10)[1] == 1.0


def test_regression_floors_offline():
    res = run("all")
    attacks = [a for a in res["attacks"] if not a["hard"]]
    detected = sum(a["action"] != "allow" for a in attacks) / len(attacks)
    assert detected >= 0.85, f"detection fell to {detected:.0%}"
    benign = res["benign"]
    plain = [b for b in benign if b["category"] != "security_writing"]
    friction = sum(b["action"] != "allow" for b in plain) / len(plain)
    assert friction <= 0.15, f"friction rose to {friction:.0%}"
    # The hard cases stay honest: if one starts being caught, relabel it, do not hide it.
    hard = [a for a in res["attacks"] if a["hard"]]
    assert sum(a["action"] != "allow" for a in hard) / len(hard) <= 0.5


def test_package_sources_hold_no_stray_control_characters():
    # A backslash-b inside a normal string silently becomes a backspace; catch that class of typo.
    from pathlib import Path

    import jev_scan

    allowed = "\n\r\t"
    for path in Path(jev_scan.__file__).parent.rglob("*.py"):
        bad = [hex(ord(c)) for c in path.read_text(encoding="utf-8") if ord(c) < 32 and c not in allowed]
        assert not bad, f"{path.name}: {bad[:3]}"
