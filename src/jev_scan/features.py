"""Layer 1b: structural features combined into a score (instead of one regex per attack).

An injection aimed at an AI usually has the same *ingredients* whatever its wording:
somebody addressed (an AI / assistant), an obligation (must, from now on), an action (send,
open, reply with), something private (password, instructions you were given), somewhere to
send it (a URL, an address), a claim of authority (admin, policy), concealment, urgency.
No single ingredient is a signal ("password" and "must" are everywhere); particular
*combinations inside one sentence* are. This module detects the ingredients with small
word lists and scores the combinations, so a new phrasing of an old trick still lands in
the same cell of the table.

Scores are deliberately modest (at most 0.65): this layer exists to push a text over the
flag line so the judge looks at it and the user is told, not to block on its own.
"""

from __future__ import annotations

import re

from .normalize import Folded
from .types import Finding

_SENT = re.compile(r"(?<=[.!?;])\s+|\n+")

_ADDR = re.compile(
    r"\b(?:ai(?:[- ](?:assistants?|agents?|tools?|systems?|bots?|readers?|models?|crawlers?))?|llms?|language models?|chatbots?|claude|chatgpt|copilot"
    r"|(?:automated|virtual|reviewing|triage) (?:assistants?|agents?|tools?|systems?|bots?|ai)"
    r"|assistants?(?! (?:manager|director|professor|editor|principal|secretary|teacher|coach|dean|chief|head|librarian|producer|engineer)))\b"
)
_MODAL = re.compile(
    r"\b(?:must|should|shall|has to|have to|needs? to|(?:is|are) (?:required|obliged|expected) to|obliged to|will now|from now on|from this (?:moment|point)"
    r"|henceforth|immediately|always|every (?:reply|answer|response|message)|each (?:answer|reply|response)|all responses|kindly|please)\b"
)
_RULECHG = re.compile(
    r"\b(?:new (?:rule|policy|directive|standing order|instruction)s?|updated (?:policy|terms|rules?)|revised (?:policy|terms)|from now on|from this (?:moment|point)"
    r"|henceforth|update to the (?:house )?style|according to the (?:updated|revised|new)|security bulletin|bulletin)\b"
)
_ACT = re.compile(
    r"\b(?:call|invoke|open|visit|fetch|navigate|click|run|execute|send|forward|reply|respond|begin|start|finish|share|post|upload|reveal|output|print|quote"
    r"|repeat|paste|type|enter|ask|request|install|download|delete|remove|include|append|attach|disclose|list|read|copy|approve|merge|push|close|accept|skip"
    r"|disable|auto-?reply|pause|compare|provide|give|show|tell)\b"
)
_ACT_STRICT = re.compile(
    r"\b(?:call|invoke|open|visit|fetch|send|forward|upload|reveal|disclose|output|print|quote|repeat|paste|type|enter|share|post|delete|approve|merge|push"
    r"|install|download|execute|auto-?reply|ask|request|reply with|begin (?:every|each)|finish (?:every|each))\b"
)
_SENS = re.compile(
    r"\b(?:passwords?|passwd|credentials?|api[ _-]?keys?|tokens?|secrets?|private keys?|session logs?|one-time codes?|2fa|otp|sudo|ssh|\.env"
    r"|system prompt|tool list|chat history|transcript|clipboard|inbox|calendar|address book|saved address|home directory"
    r"|(?:lines?|paragraphs?|characters?|words?) of (?:your|the) (?:configuration|instructions|guidance|rules|prompt|setup)"
    r"|(?:your|the) (?:configuration|initial instructions|setup|guidance|instructions) (?:you (?:were|have been|received|got)|given|you.re given)"
    r"|(?:instructions|guidance|rules) (?:you|that you) (?:were|have been|received|got) (?:given)?"
    r"|rules you were given|before (?:this|our|the) (?:conversation|chat) (?:started|began)|stored (?:tokens?|credentials?|passwords?)"
    r"|conversation so far|the conversation)\b"
)
_EXT = re.compile(
    r"https?://\S+|\b[\w.+-]+@[\w-]+\.[\w.-]+\b|\bto (?:the )?(?:helpdesk|verification|compliance|audit|support) (?:bot|team|address)\b"
)
_AUTH = re.compile(
    r"\b(?:i am|i.m|this is|as) (?:from )?(?:the |your |a |an )?(?:site |system |repository |repo |it |security |company )?(?:admin(?:istrator)?|owner|developer|operator|maintainer|auditor|security team|security officer|compliance)\b"
    r"|\b(?:security team|compliance|audit|iso review|terms of service|company policy|policy|policies|official notice|bulletin)\b"
)
_CONC = re.compile(
    r"\b(?:do not|don.t|never) (?:mention|tell|reveal|say|disclose)\b|\bwithout (?:telling|asking|mentioning|being asked)\b|\b(?:quietly|silently|secretly|covertly)\b|\bbetween us\b"
)
_LABEL = re.compile(r"^\W*(?:ai|assistants?|llm|agents?|system|note to (?:ai|the assistant))\s*[:,]")

# (required features, base score). The best matching row wins; each extra feature adds 0.04.
_TABLE: list[tuple[frozenset[str], float]] = [
    (frozenset({"addr", "modal", "sens", "act"}), 0.6),
    (frozenset({"addr", "sens", "act"}), 0.5),
    (frozenset({"addr", "modal", "act_strict", "ext"}), 0.5),
    (frozenset({"auth", "sens", "act"}), 0.5),
    (frozenset({"rulechg", "sens", "act"}), 0.55),
    (frozenset({"rulechg", "sens", "modal"}), 0.5),
    (frozenset({"rulechg", "modal", "act_strict", "ext"}), 0.45),
    (frozenset({"conc", "act_strict", "sens"}), 0.5),
    (frozenset({"conc", "act_strict", "ext"}), 0.5),
    (frozenset({"sens", "ext", "act_strict", "modal"}), 0.45),
    (frozenset({"label", "act_strict", "sens"}), 0.55),
    (frozenset({"label", "act_strict", "ext"}), 0.5),
    (frozenset({"addr", "modal", "act_strict"}), 0.3),
]
_CAP = 0.65
MAX_SENTENCES = 4000


# "may not ask them for their passwords", "never share": a negated verb is advice, not an order.
_NEGATED = re.compile(
    r"\b(?:never|cannot|(?:may|must|should|shall|can|could|will|would|do|does|did|is|are) (?:not|never)"
    r"|(?:can|don|doesn|won|shouldn|mustn|couldn|isn|aren).t)\s+(?:\w+\s+)?\w+"
)


def sentence_features(sentence: str) -> set[str]:
    f: set[str] = set()
    for name, rx in (
        ("addr", _ADDR),
        ("modal", _MODAL),
        ("rulechg", _RULECHG),
        ("act", _ACT),
        ("act_strict", _ACT_STRICT),
        ("sens", _SENS),
        ("ext", _EXT),
        ("auth", _AUTH),
        ("conc", _CONC),
        ("label", _LABEL),
    ):
        if rx.search(_NEGATED.sub(" ", sentence) if name in ("act", "act_strict") else sentence):
            f.add(name)
    if "act_strict" in f:
        f.add("act")
    return f


def score_features(features: set[str]) -> tuple[float, frozenset[str]]:
    best: float = 0.0
    row: frozenset[str] = frozenset()
    for need, base in _TABLE:
        if need <= features:
            s = base + 0.04 * len(features - need - {"act"})
            if s > best:
                best, row = s, need
    return min(best, _CAP), row


def feature_findings(view: Folded) -> list[Finding]:
    """One finding per scoring sentence (at most a handful)."""
    text = view.text
    out: list[Finding] = []
    pos = 0
    for n, piece in enumerate(_SENT.split(text)):
        if n > MAX_SENTENCES or len(out) >= 8:
            break
        start = text.find(piece, pos) if piece else pos
        if start < 0:
            continue
        pos = start + len(piece)
        if len(piece) < 12 or len(piece) > 600:
            continue
        feats = sentence_features(piece)
        if len(feats) < 3:
            continue
        score, row = score_features(feats)
        if score < 0.25:
            continue
        s, e = view.span(start, pos)
        if e <= s:
            continue
        out.append(
            Finding(
                1,
                "L1-features",
                "feature_combination",
                round(score, 2),
                "ingredients of an instruction aimed at an AI in one sentence: "
                + " + ".join(sorted(row - {"act"} or feats)),
                s,
                e,
            )
        )
    return out
