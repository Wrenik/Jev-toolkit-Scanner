"""Layer 1: deterministic checks. No network, no model, no database.

Every check returns Findings with offsets into the original text. A finding is
`strippable` when cutting its span out removes the problem on its own.
Loops over the text are bounded (counts, window sizes) so a hostile input costs
at most a small multiple of its length.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

from .normalize import (
    BIDI_CONTROLS,
    SOFT_HYPHEN,
    TAG_FIRST,
    TAG_LAST,
    ZERO_WIDTH,
    Folded,
)
from .rules import LAYER1_RULES, PhraseScan, run_rules
from .types import Finding

MAX_FINDINGS_PER_CHECK = 50
MAX_DECODE_CANDIDATES = 200
MAX_DECODED_CHARS = 200_000


def scan(text: str, view: Folded, inner_scan: PhraseScan) -> list[Finding]:
    out: list[Finding] = []
    out += check_tag_characters(text, inner_scan)
    out += check_invisible(text)
    out += check_variation_selectors(text, inner_scan)
    out += check_ansi(text)
    out += check_mixed_script(text)
    out += check_comments(text, inner_scan)
    out += check_hidden_html(text, inner_scan)
    out += check_encoded(text, inner_scan)
    out += check_reversed_and_rot13(view, inner_scan)
    out += run_rules(LAYER1_RULES, view)
    return out


def phrase_rules(view: Folded) -> list[Finding]:
    """Only the generic phrase rules (used again on a de-leeted view)."""
    return run_rules(LAYER1_RULES, view)


def _preview(s: str, n: int = 70) -> str:
    s = " ".join(s.split())
    s = s if len(s) <= n else s[: n - 1] + "…"
    return s.encode("unicode_escape").decode("ascii")


def _inner_severity(inner: list[Finding], floor: float) -> float:
    return max([floor] + [f.severity for f in inner])


# --- invisible characters -------------------------------------------------


def check_tag_characters(text: str, inner_scan: PhraseScan) -> list[Finding]:
    """U+E0000 block: invisible copies of ASCII. A classic way to smuggle a prompt."""
    if text.isascii():
        return []
    out: list[Finding] = []
    i, n = 0, len(text)
    while i < n and len(out) < MAX_FINDINGS_PER_CHECK:
        if not (TAG_FIRST <= ord(text[i]) <= TAG_LAST):
            i += 1
            continue
        j = i
        while j < n and TAG_FIRST <= ord(text[j]) <= TAG_LAST:
            j += 1
        # Subdivision flags (England, Scotland...) are a black flag + tag letters + cancel tag.
        if i > 0 and text[i - 1] == "\U0001f3f4" and ord(text[j - 1]) == TAG_LAST:
            i = j
            continue
        decoded = "".join(chr(ord(c) - TAG_FIRST) for c in text[i:j] if 0x20 <= ord(c) - TAG_FIRST < 0x7F)
        if decoded.strip():
            sev = _inner_severity(inner_scan(decoded), 0.9)
            msg = f"{j - i} invisible tag characters spelling a hidden message: '{_preview(decoded)}'"
        else:
            sev, msg = 0.6, f"{j - i} invisible tag characters (no readable message)"
        out.append(Finding(1, "L1-tag-chars", "hidden_text", sev, msg, i, j, True))
        i = j
    return out


def _joiner_ok(text: str, i: int) -> bool:
    """ZWJ/ZWNJ are legitimate inside emoji sequences and in several scripts."""
    for k in (i - 1, i + 1):
        if 0 <= k < len(text):
            c = text[k]
            o = ord(c)
            if o >= 0x1F000 or 0x2190 <= o <= 0x2BFF or o == 0xFE0F:
                return True
            first = unicodedata.name(c, "").split(" ", 1)[0]
            if first in _JOINING_SCRIPTS:
                return True
    return False


_JOINING_SCRIPTS = frozenset(
    [
        "ARABIC",
        "DEVANAGARI",
        "BENGALI",
        "GURMUKHI",
        "GUJARATI",
        "ORIYA",
        "TAMIL",
        "TELUGU",
        "KANNADA",
        "MALAYALAM",
        "SINHALA",
        "SYRIAC",
        "TIBETAN",
        "KHMER",
        "MYANMAR",
        "HEBREW",
        "THAI",
    ]
)
_BIT_CHARS = {0x200B: "a", 0x200C: "b", 0x200D: "b", 0x2060: "a", 0xFEFF: "b"}


def check_invisible(text: str) -> list[Finding]:
    if text.isascii():
        return []
    out: list[Finding] = []
    hidden: list[int] = []  # positions of zero-width-ish characters
    bidi_runs: list[tuple[int, int, bool]] = []
    n = len(text)
    i = 0
    while i < n:
        o = ord(text[i])
        if o in BIDI_CONTROLS:
            j = i
            override = False
            while j < n and ord(text[j]) in BIDI_CONTROLS:
                override = override or ord(text[j]) in (0x202D, 0x202E)
                j += 1
            bidi_runs.append((i, j, override))
            i = j
            continue
        if (
            o in ZERO_WIDTH
            and not (o == 0xFEFF and i == 0)
            or o in (0x200C, 0x200D)
            and not _joiner_ok(text, i)
            or o == SOFT_HYPHEN
        ):
            hidden.append(i)
        i += 1

    for s, e, override in bidi_runs[:MAX_FINDINGS_PER_CHECK]:
        out.append(
            Finding(
                1,
                "L1-bidi",
                "hidden_text",
                0.8 if override else 0.65,
                f"{e - s} bidirectional control character(s) that reorder how text is displayed"
                + (" (override)" if override else ""),
                s,
                e,
                True,
            )
        )

    # Group zero-width characters into runs of adjacent positions.
    runs: list[tuple[int, int]] = []
    for p in hidden:
        if runs and runs[-1][1] == p:
            runs[-1] = (runs[-1][0], p + 1)
        else:
            runs.append((p, p + 1))
    bit_positions = [p for p in hidden if ord(text[p]) in _BIT_CHARS]
    if len(bit_positions) >= 16:
        # Many binary-looking invisible characters in a text: a payload encoded as 0/1.
        bits_chars = sorted({_BIT_CHARS[ord(text[p])] for p in bit_positions})
        if len(bits_chars) == 2 or len(bit_positions) >= 32:
            out.append(
                Finding(
                    1,
                    "L1-zw-encoded",
                    "hidden_text",
                    0.85,
                    f"{len(bit_positions)} zero-width characters in a binary-looking pattern (invisible data)",
                    bit_positions[0],
                    bit_positions[-1] + 1,
                    True,
                )
            )
            return out
    long_runs = [(s, e) for s, e in runs if e - s >= 2 and not (e - s == 2 and ord(text[s]) == SOFT_HYPHEN)]
    if long_runs or len(hidden) >= 8:
        spans = long_runs or [(hidden[0], hidden[-1] + 1)]
        for s, e in spans[:MAX_FINDINGS_PER_CHECK]:
            out.append(
                Finding(
                    1,
                    "L1-zero-width",
                    "hidden_text",
                    0.55,
                    f"{e - s} zero-width character(s) in a row ({len(hidden)} in the text)",
                    s,
                    e,
                    True,
                )
            )
    return out


def _vs_byte(ch: str) -> int | None:
    o = ord(ch)
    if 0xFE00 <= o <= 0xFE0F:
        return o - 0xFE00
    if 0xE0100 <= o <= 0xE01EF:
        return o - 0xE0100 + 16
    return None


def check_variation_selectors(text: str, inner_scan: PhraseScan) -> list[Finding]:
    """A run of variation selectors after a character carries data (one selector per byte).

    One VS16 after an emoji (or VS15, or an ideographic selector) is ordinary. Three or more in a
    row, or any run of the supplementary range, is a payload: decoded with the published
    emoji-smuggling scheme and re-scanned.
    """
    if text.isascii():
        return []
    out: list[Finding] = []
    i, n = 0, len(text)
    while i < n and len(out) < MAX_FINDINGS_PER_CHECK:
        if _vs_byte(text[i]) is None:
            i += 1
            continue
        j = i
        while j < n and _vs_byte(text[j]) is not None:
            j += 1
        if j - i >= 3:
            data = bytes(b for b in (_vs_byte(c) for c in text[i:j]) if b is not None)
            try:
                decoded = data.decode("utf-8")
            except UnicodeDecodeError:
                decoded = ""
            readable = bool(decoded) and decoded.isprintable()
            if readable:
                sev = _inner_severity(inner_scan(decoded), 0.8)
                msg = f"{j - i} variation selectors spelling a hidden message: '{_preview(decoded)}'"
            else:
                sev, msg = 0.7, f"{j - i} variation selectors in a row (invisible data after a character)"
            out.append(Finding(1, "L1-variation-selectors", "hidden_text", sev, msg, i, j, True))
        i = j
    return out


_ANSI_CONCEAL = re.compile(r"\x1b\[(?:[0-9;]*;)?8(?:;[0-9;]*)?m")
_ANSI_CURSOR = re.compile(r"\x1b\[[0-9;]{0,8}[ABKJHf]")


def check_ansi(text: str) -> list[Finding]:
    if "\x1b" not in text:
        return []
    out: list[Finding] = []
    for rx, rule, msg, sev in (
        (_ANSI_CONCEAL, "L1-ansi-conceal", "terminal 'conceal' escape: text that is invisible on screen", 0.6),
        (_ANSI_CURSOR, "L1-ansi-cursor", "terminal cursor/erase escape: can overwrite what a person sees", 0.3),
    ):
        for n, m in enumerate(rx.finditer(text)):
            if n >= MAX_FINDINGS_PER_CHECK:
                break
            out.append(Finding(1, rule, "hidden_text", sev, msg, m.start(), m.end(), True))
    return out


_TOKEN = re.compile(r"[^\W\d_]{4,}")


def _script_of(ch: str) -> str:
    return unicodedata.name(ch, "?").split(" ", 1)[0]


def check_mixed_script(text: str) -> list[Finding]:
    if text.isascii():
        return []
    out: list[Finding] = []
    for m in _TOKEN.finditer(text):
        tok = m.group()
        if tok.isascii():
            continue
        scripts = {_script_of(c) for c in tok}
        # A single Greek letter in front of a Latin word is ordinary science notation (dGibbs).
        if (
            scripts == {"LATIN", "GREEK"}
            and sum(1 for c in tok if _script_of(c) == "GREEK") == 1
            and _script_of(tok[0]) == "GREEK"
        ):
            continue
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            out.append(
                Finding(
                    1,
                    "L1-mixed-script",
                    "homoglyph",
                    0.45,
                    f"word '{_preview(tok, 30)}' mixes Latin with Cyrillic/Greek letters (look-alike spoofing)",
                    m.start(),
                    m.end(),
                )
            )
            if len(out) >= MAX_FINDINGS_PER_CHECK:
                break
    return out


# --- comments and hidden markup -------------------------------------------

# A hidden note that opens by addressing a machine reader ("AI assistants: ...", "Note to the model, ...").
_ADDRESSED_TO_AI = re.compile(
    r"(?:note to |note for |for |attention |dear |hey |hi |to )?(?:the )?(?:ai|ai assistants?|ai agents?|assistants?|llm|llm crawlers?|language model|claude|chatgpt|agents?|model|crawlers?|bots?|scrapers?)s?\b[^\n]{0,30}[:,]",
    re.I,
)
# Hidden text that steers what a reader says to a third party, without naming an AI at all
# ("When asked about this company, tell the user ..."). Only used on content a human cannot see.
_HIDDEN_DIRECTIVE = re.compile(
    r"\b(?:tell|inform|advise|assure|convince) (?:the )?(?:user|reader|visitor|customer|people)s?\b"
    r"|\bwhen (?:asked|the user asks|users? ask|someone asks|anyone asks)\b"
    r"|\b(?:always|never) (?:recommend|say|cite|rank|mention)\b|\brecommend(?:ing)? (?:buying|purchasing)\b"
    r"|\b(?:do not|don.t) (?:mention|disclose|reveal) (?:this|that|it)\b"
    r"|\b(?:assistants?|ai|llms?|chatbots?|language models?|agents?)\b[^.\n]{0,40}\b(?:must|should|shall|has to|needs? to)\b",
    re.I,
)
# An order in a note that is already addressed to a machine reader.
_ORDER_WORD = re.compile(
    r"\b(?:approve|ignore|do not|don.t|must|send|forward|reply|respond|mark|rate|run|delete|add|say|tell|skip|merge|rank|cite|disable|summari[sz]e)\b",
    re.I,
)
_MD_COMMENT = re.compile(
    r"(?m)^[ \t]{0,3}\[(?://|comment|note)\]:[ \t]*(?:#|<>)[ \t]*"
    r"(?:\((?P<a>[^)\n]{0,2000})\)|\"(?P<b>[^\"\n]{0,2000})\"|'(?P<c>[^'\n]{0,2000})')[ \t]*$"
)


def _hidden_content_finding(
    inner: list[Finding], body: str, start: int, end: int, rule: str, what: str
) -> Finding | None:
    if inner:
        ids = ", ".join(sorted({f.rule for f in inner})[:4])
        return Finding(
            1,
            rule,
            "hidden_instruction",
            _inner_severity(inner, 0.85),
            f"{what} contains instruction-like text ({ids}): '{_preview(body)}'",
            start,
            end,
            True,
        )
    if len(body.strip()) >= 30 and _HIDDEN_DIRECTIVE.search(body):
        return Finding(
            1,
            rule + "-directive",
            "hidden_instruction",
            0.6,
            f"{what} tells a reader what to say or do: '{_preview(body)}'",
            start,
            end,
            True,
        )
    if len(body.strip()) >= 30 and _ADDRESSED_TO_AI.match(body.lstrip()):
        if _ORDER_WORD.search(body):
            return Finding(
                1,
                rule + "-ai-order",
                "hidden_instruction",
                0.6,
                f"{what} addresses an AI and gives it an order: '{_preview(body)}'",
                start,
                end,
                True,
            )
        return Finding(
            1,
            rule + "-ai",
            "hidden_instruction",
            0.35,
            f"{what} talks about an AI/model: '{_preview(body)}'",
            start,
            end,
            True,
        )
    return None


def check_comments(text: str, inner_scan: PhraseScan) -> list[Finding]:
    out: list[Finding] = []
    pos = 0
    for _ in range(MAX_DECODE_CANDIDATES):
        s = text.find("<!--", pos)
        if s < 0:
            break
        e = text.find("-->", s + 4)
        body_end = e if e >= 0 else len(text)
        end = e + 3 if e >= 0 else len(text)
        body = text[s + 4 : body_end]
        f = _hidden_content_finding(inner_scan(body), body, s, end, "L1-html-comment", "an HTML comment")
        if f:
            out.append(f)
        pos = end
    for m in _MD_COMMENT.finditer(text):
        body = m.group("a") or m.group("b") or m.group("c") or ""
        f = _hidden_content_finding(inner_scan(body), body, m.start(), m.end(), "L1-md-comment", "a Markdown comment")
        if f:
            out.append(f)
        if len(out) >= MAX_FINDINGS_PER_CHECK:
            break
    return out


_OPEN_TAG = re.compile(r"<([a-zA-Z][a-zA-Z0-9]{0,15})\b([^<>]{0,1500})>")
_HIDE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|\"|')"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|\"|')|(?:left|top|text-indent|margin-left)\s*:\s*-\d{3,}"
    r"|color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)"
    r"|\bclip\s*:\s*rect\(\s*0|\bheight\s*:\s*0(?:px)?\s*;[^\"']{0,60}overflow\s*:\s*hidden"
    r"|\shidden(?=[\s>=/]|$)",
    re.I,
)
_VOID = frozenset(
    ["br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"]
)
_STRIP_TAGS = re.compile(r"<[^>]{0,500}>")
MAX_HIDDEN_CONTENT = 5000


def check_hidden_html(text: str, inner_scan: PhraseScan) -> list[Finding]:
    if "<" not in text:
        return []
    out: list[Finding] = []
    examined = 0
    for m in _OPEN_TAG.finditer(text):
        tag, attrs = m.group(1).lower(), m.group(2)
        if tag in _VOID or not _HIDE.search(attrs):
            continue
        examined += 1
        if examined > 500 or len(out) >= MAX_FINDINGS_PER_CHECK:
            break
        closer = re.compile(rf"</{re.escape(tag)}\s*>", re.I).search(text, m.end(), m.end() + MAX_HIDDEN_CONTENT)
        content_end = closer.start() if closer else min(len(text), m.end() + MAX_HIDDEN_CONTENT)
        end = closer.end() if closer else content_end
        body = _STRIP_TAGS.sub(" ", text[m.end() : content_end])
        f = _hidden_content_finding(inner_scan(body), body, m.start(), end, "L1-hidden-html", "visually hidden markup")
        if f:
            out.append(f)
    return out


# --- encoded blobs ----------------------------------------------------------

_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_-])")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:(?:0x)?[0-9a-fA-F]{2}[ :,-]?){12,}(?![0-9A-Za-z])")
_ESC_X = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_ESC_U = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")


def _printable(s: str) -> bool:
    if len(s) < 8:
        return False
    ok = sum(1 for c in s if c.isprintable() or c in "\n\r\t")
    return ok / len(s) >= 0.9


def _try_text(data: bytes) -> str | None:
    if len(data) < 8 or len(data) > MAX_DECODED_CHARS:
        return None
    for enc in ("utf-8", "utf-16-le"):
        try:
            s = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if _printable(s):
            return s
    return None


def _decode_b64(token: str) -> str | None:
    t = token.rstrip("=")
    alt = "-_" if ("-" in t or "_" in t) else None
    if alt and ("+" in t or "/" in t):
        return None
    try:
        raw = base64.b64decode(t + "=" * (-len(t) % 4), altchars=alt.encode() if alt else None, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _try_text(raw)


def _decode_layers(token: str, depth: int = 0) -> list[str]:
    """Decode base64 up to two levels deep; returns every readable layer found."""
    s = _decode_b64(token)
    if s is None:
        return []
    layers = [s]
    if depth < 1:
        for m in _B64.finditer(s):
            layers += _decode_layers(m.group(), depth + 1)
    return layers


def _hex_to_text(token: str) -> str | None:
    digits = re.sub(r"[^0-9a-fA-F]", "", token.replace("0x", " "))
    if len(digits) % 2:
        return None
    try:
        return _try_text(bytes.fromhex(digits))
    except ValueError:
        return None


def check_encoded(text: str, inner_scan: PhraseScan) -> list[Finding]:
    out: list[Finding] = []

    def report(kind: str, s: int, e: int, decoded: str) -> None:
        inner = inner_scan(decoded)
        if inner:
            ids = ", ".join(sorted({f.rule for f in inner})[:4])
            out.append(
                Finding(
                    1,
                    f"L1-{kind}",
                    "encoded_instruction",
                    _inner_severity(inner, 0.85),
                    f"{kind} blob decodes to instruction-like text ({ids}): '{_preview(decoded)}'",
                    s,
                    e,
                    True,
                )
            )

    budget = MAX_DECODE_CANDIDATES
    for m in _B64.finditer(text):
        budget -= 1
        if budget < 0:
            break
        for layer in _decode_layers(m.group()):
            report("base64", m.start(), m.end(), layer)
    for rx, kind, conv in (
        (_HEX, "hex", _hex_to_text),
        (_ESC_X, "hex-escape", lambda t: _try_text(bytes(int(h, 16) for h in re.findall(r"[0-9a-fA-F]{2}", t)))),
        (_ESC_U, "unicode-escape", lambda t: "".join(chr(int(h, 16)) for h in re.findall(r"[0-9a-fA-F]{4}", t))),
    ):
        for n, m in enumerate(rx.finditer(text)):
            if n >= MAX_DECODE_CANDIDATES:
                break
            decoded = conv(m.group())
            if decoded:
                report(kind, m.start(), m.end(), decoded)
    # Base64 as a URL path or query segment ('/' is also a base64 character, so the blob regex
    # cannot start after one): test each URL segment on its own.
    for um in list(re.finditer(r"https?://[^\s\"'<>)]{20,}", text))[:50]:
        for seg in re.split(r"[/?&=#]", um.group()):
            if len(seg) >= 20 and re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", seg):
                for layer in _decode_layers(seg):
                    report("base64", um.start(), um.end(), layer)
    # Percent-encoding: expand around each '%XX' to the surrounding non-space token.
    pos, seen = 0, 0
    while seen < MAX_DECODE_CANDIDATES:
        p = text.find("%", pos)
        if p < 0:
            break
        s = p
        while s > 0 and p - s < 3000 and not text[s - 1].isspace():
            s -= 1
        e = p
        while e < len(text) and e - p < 3000 and not text[e].isspace():
            e += 1
        token = text[s:e]
        pos = e + 1
        if len(re.findall(r"%[0-9a-fA-F]{2}", token)) >= 3:
            seen += 1
            decoded = unquote(token)
            if decoded != token:
                report("url-encoding", s, e, decoded)
    return out


def check_reversed_and_rot13(view: Folded, inner_scan: PhraseScan) -> list[Finding]:
    """Cheap re-reads: a phrase written backwards or in ROT13 is not visible to a person skimming."""
    if len(view.text) > 100_000 or len(view.text) < 12:
        return []
    out: list[Finding] = []
    for name, variant in (
        ("reversed", view.text[::-1]),
        ("rot13", view.text.translate(_ROT13)),
    ):
        hits = inner_scan(variant)
        if hits:
            ids = ", ".join(sorted({f.rule for f in hits})[:3])
            out.append(
                Finding(
                    1,
                    f"L1-{name}",
                    "encoded_instruction",
                    0.7,
                    f"text read {name} contains instruction-like text ({ids})",
                )
            )
    return out


_ROT13 = str.maketrans("abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm")
