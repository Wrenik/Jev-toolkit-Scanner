"""Explainable stripping: cut the strippable spans out and keep a record that can undo it.

Every removed span becomes one log entry: why (rule), what kind, where it was
(offsets in the original and the position in the cleaned text), a hash of what
was removed and the removed text itself in escaped form. `reconstruct` rebuilds
the original from the cleaned text plus the entries, and a test checks the
round trip, so "reversible" is a tested claim and not a hope.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .types import Finding

MAX_RECORDED_CHARS = 4000
# Invisible characters are removed silently; anything with content leaves a visible marker.
_SILENT = {"L1-tag-chars", "L1-zero-width", "L1-zw-encoded", "L1-bidi", "L1-ansi-conceal", "L1-ansi-cursor"}


def _escape(s: str) -> str:
    return s.encode("unicode_escape").decode("ascii")


def strippable_spans(findings: list[Finding]) -> list[tuple[int, int, list[Finding]]]:
    """Merge overlapping strippable findings into non-overlapping spans."""
    items = sorted(
        (f for f in findings if f.strippable and f.start is not None and f.end is not None), key=lambda f: f.start or 0
    )
    spans: list[tuple[int, int, list[Finding]]] = []
    for f in items:
        f_start, f_end = f.start or 0, f.end or 0
        if spans and f_start <= spans[-1][1]:
            s, e, group = spans[-1]
            spans[-1] = (s, max(e, f_end), group + [f])
        else:
            spans.append((f_start, f_end, [f]))
    return spans


def apply_strip(text: str, findings: list[Finding]) -> tuple[str, list[dict[str, Any]]]:
    out: list[str] = []
    entries: list[dict[str, Any]] = []
    cursor = 0
    produced = 0
    for start, end, group in strippable_spans(findings):
        out.append(text[cursor:start])
        produced += start - cursor
        removed = text[start:end]
        rules = sorted({f.rule for f in group})
        marker = "" if all(r in _SILENT for r in rules) else f"[jev-scan removed {len(removed)} chars: {rules[0]}]"
        entries.append(
            {
                "rules": rules,
                "why": group[0].message,
                "orig_start": start,
                "orig_end": end,
                "at": produced,  # position of the marker (or the gap) in the cleaned text
                "marker": marker,
                "removed_chars": len(removed),
                "removed_sha256": hashlib.sha256(removed.encode("utf-8", "surrogatepass")).hexdigest(),
                "removed_escaped": _escape(removed[:MAX_RECORDED_CHARS]),
                "complete": len(removed) <= MAX_RECORDED_CHARS,
            }
        )
        out.append(marker)
        produced += len(marker)
        cursor = end
    out.append(text[cursor:])
    return "".join(out), entries


def reconstruct(cleaned: str, entries: list[dict[str, Any]]) -> str:
    """Inverse of apply_strip, as far as the entries are `complete`."""
    pieces: list[str] = []
    cursor = 0
    for e in entries:
        pieces.append(cleaned[cursor : e["at"]])
        pieces.append(e["removed_escaped"].encode("ascii").decode("unicode_escape"))
        cursor = e["at"] + len(e["marker"])
    pieces.append(cleaned[cursor:])
    return "".join(pieces)
