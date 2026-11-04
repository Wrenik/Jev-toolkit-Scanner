"""Redaction before text leaves the machine for the judge (layer 3): the shared `jev_core.redact`.

Best effort, not a guarantee. Anything it misses is sent as is, which is why layer 3 is off for
local files by default. Returns (text, number of redactions).
"""

from __future__ import annotations

from jev_core.redact import redact as _redact


def redact(text: str) -> tuple[str, int]:
    clean, found = _redact(text)
    return clean, len(found)
