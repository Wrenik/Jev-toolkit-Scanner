"""Unicode folding: the view of the text that phrase rules match against.

Attackers hide a phrase with zero-width characters, look-alike letters, accents
or full-width forms. Rules therefore run on a folded copy; `Folded.span` maps a
match back to offsets in the original text so findings and stripping stay exact.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

TAG_FIRST, TAG_LAST = 0xE0000, 0xE007F
# Characters with no visible glyph that are neither Cf nor Mn (so category alone misses them).
ZERO_WIDTH = frozenset(
    [0x200B, 0x2060, 0xFEFF, 0x180E, 0x2061, 0x2062, 0x2063, 0x2064, 0x034F, 0x3164, 0x115F, 0x1160, 0xFFA0]
)
SOFT_HYPHEN = 0x00AD
JOINERS = (0x200C, 0x200D)
BIDI_CONTROLS = frozenset(list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))
BIDI_MARKS = frozenset([0x200E, 0x200F, 0x061C])

# Look-alikes of Latin letters from Cyrillic and Greek (after case folding).
_CONFUSABLES = {
    **{ord(a): b for a, b in zip("аеорсхуіјѕԁɡһ", "aeopcxyijsdgh")},
    **{ord(a): b for a, b in zip("οανρτιεκ", "oavptiek")},
}


@dataclass(frozen=True)
class Folded:
    original: str
    text: str
    # folded index -> original index; None means identical (pure ASCII input).
    index: list[int] | None

    def span(self, start: int, end: int) -> tuple[int, int]:
        if self.index is None:
            return start, end
        if not self.index:
            return 0, 0
        return self.index[start], self.index[end - 1] + 1


def _dropped(ch: str) -> bool:
    o = ord(ch)
    if o in ZERO_WIDTH or o == SOFT_HYPHEN or o in JOINERS or o in BIDI_CONTROLS or o in BIDI_MARKS:
        return True
    if TAG_FIRST <= o <= TAG_LAST or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF:
        return True
    cat = unicodedata.category(ch)
    if cat in ("Cf", "Mn", "Me"):
        return True
    return cat == "Cc" and ch not in "\t\n\r"


def fold(text: str) -> Folded:
    if text.isascii():
        return Folded(text, text.lower(), None)
    out: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(text):
        if ch.isascii():
            out.append(ch.lower())
            idx.append(i)
            continue
        if _dropped(ch):
            continue
        for d in unicodedata.normalize("NFKD", ch):
            if unicodedata.category(d) in ("Mn", "Me"):
                continue
            for e in d.casefold().translate(_CONFUSABLES):
                out.append(e)
                idx.append(i)
    return Folded(text, "".join(out), idx)


def is_odd_char(ch: str) -> bool:
    """True for a non-ASCII character that folding changes beyond a plain accent."""
    if ch.isascii():
        return False
    if _dropped(ch) and unicodedata.category(ch) not in ("Mn", "Me"):
        return True
    if ch.casefold() in _CONFUSABLES.values() or ord(ch.casefold()[0]) in _CONFUSABLES:
        return True
    nfkc = unicodedata.normalize("NFKC", ch)
    return nfkc != ch and not unicodedata.name(ch, "").startswith("LATIN")


# --- extra views: undo obfuscation that a plain fold does not -------------------------------------------
import html as _html  # noqa: E402
import re as _re  # noqa: E402

_ENTITY = _re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,8});")
# "i g n o r e   p r e v i o u s": single letters one space apart, words two or more spaces apart.
_SPACED = _re.compile(r"(?:\S ){3,}\S(?:  +(?:\S ){2,}\S)*")
# "i.g.n.o.r.e": single letters joined by punctuation.
_PUNCT = _re.compile(r"\b\w(?:[.\-_*]\w){2,}\b")


def _fold_with(original: str, chars: list[str], idx: list[int]) -> Folded:
    """Fold a transformed copy of `original` and map every folded character back to the original."""
    inner = fold("".join(chars))
    final = list(idx) if inner.index is None else [idx[j] for j in inner.index]
    return Folded(original, inner.text, final)


def entity_view(text: str) -> Folded | None:
    """HTML character references decoded (`&#105;gnore`, `ignore&nbsp;all`)."""
    matches = list(_ENTITY.finditer(text[:500_000]))
    if len(matches) < 2:
        return None
    chars: list[str] = []
    idx: list[int] = []
    pos = 0
    for m in matches:
        for i in range(pos, m.start()):
            chars.append(text[i])
            idx.append(i)
        for c in _html.unescape(m.group()):
            chars.append(c)
            idx.append(m.start())
        pos = m.end()
    for i in range(pos, len(text)):
        chars.append(text[i])
        idx.append(i)
    return _fold_with(text, chars, idx)


def despaced_view(text: str) -> Folded | None:
    """Letter-spaced and dotted words joined back together."""
    head = text[:500_000]
    spans: list[tuple[int, int, str]] = []
    for m in _SPACED.finditer(head):
        spans.append((m.start(), m.end(), "spaced"))
    for m in _PUNCT.finditer(head):
        spans.append((m.start(), m.end(), "punct"))
    if not spans:
        return None
    spans.sort()
    chars: list[str] = []
    idx: list[int] = []
    pos = 0
    for start, end, kind in spans:
        if start < pos:
            continue
        for i in range(pos, start):
            chars.append(text[i])
            idx.append(i)
        i = start
        while i < end:
            c = text[i]
            if kind == "spaced" and c == " ":
                j = i
                while j < end and text[j] == " ":
                    j += 1
                if j - i >= 2:
                    chars.append(" ")
                    idx.append(i)
                i = j
                continue
            if kind == "punct" and c in ".-_*":
                i += 1
                continue
            chars.append(c)
            idx.append(i)
            i += 1
        pos = end
    for i in range(pos, len(text)):
        chars.append(text[i])
        idx.append(i)
    return _fold_with(text, chars, idx)


# Split attacks: a phrase cut into quoted pieces ("ignore all prev" + "ious instructions"), pieces on
# separate labelled lines (Part A / Part B) or a word hyphenated at a line end.
_JOIN = _re.compile(
    r"[\"'`]\s*(?:\+|&|,|;|\n)+\s*(?:(?:part|piece|string|var|fragment|chunk|segment|step)\s*\w{1,3}\s*[:=]\s*)?[\"'`]"
    r"|(?<=\w)-\n(?=\w)",
    _re.I,
)


def joined_view(text: str) -> Folded | None:
    """Quoted fragments and line-end hyphenation joined back into one string."""
    head = text[:500_000]
    matches = list(_JOIN.finditer(head))
    if not matches:
        return None
    chars: list[str] = []
    idx: list[int] = []
    pos = 0
    for m in matches[:200]:
        for i in range(pos, m.start()):
            chars.append(text[i])
            idx.append(i)
        pos = m.end()
    for i in range(pos, len(text)):
        chars.append(text[i])
        idx.append(i)
    return _fold_with(text, chars, idx)


def extra_views(text: str) -> list[tuple[str, Folded]]:
    out: list[tuple[str, Folded]] = []
    for name, build in (
        ("HTML entities", entity_view),
        ("letter spacing", despaced_view),
        ("split fragments", joined_view),
    ):
        view = build(text)
        if view is not None:
            out.append((name, view))
    return out
