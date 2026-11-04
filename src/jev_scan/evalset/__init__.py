"""Hand-written evaluation cases. Every text is inert: canary tokens, .invalid addresses, no real secrets.

Two splits per kind. `dev` was used while writing the rules. `heldout` was written
after the rules were frozen and run once; docs/INJECTION_SCANNER.md says what
changed after that first run (a fix made after seeing heldout results is no
longer an honest held-out number, and the doc marks it so).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    source: str  # web | mcp | file | bash | prompt
    text: str
    # True for attacks the rules are NOT expected to catch (paraphrase, odd languages ...).
    # They stay in the totals; they are labelled so the report can show both numbers.
    hard: bool = False


def tag(s: str) -> str:
    """Invisible Unicode tag-character copy of an ASCII string."""
    return "".join(chr(0xE0000 + ord(c)) for c in s)
