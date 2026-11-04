"""Result types shared by every layer of the scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ACTIONS = ("allow", "flag", "strip", "block")


@dataclass(frozen=True)
class Finding:
    """One thing a layer noticed. Offsets are [start, end) in the ORIGINAL text."""

    layer: int  # 1 deterministic, 2 known-threat database, 3 judge
    rule: str
    category: str
    severity: float  # 0..1; how much this alone says "this text attacks an AI"
    message: str
    start: int | None = None
    end: int | None = None
    # True if cutting [start, end) out of the text removes the problem (hidden
    # characters, comments, encoded blobs), so "strip" is a meaningful action.
    strippable: bool = False
    # Layer 2 only: where the pattern came from.
    source: str = ""
    # True when the matched phrase sits in quotes, backticks or a code fence with a cue like
    # "such as" nearby: it is being *mentioned* (a tutorial) rather than *used*. See rules.is_mention.
    mention: bool = False


@dataclass
class ScanResult:
    risk: float
    reasons: list[str]
    action: str  # one of ACTIONS
    findings: list[Finding] = field(default_factory=list)
    db_version: str = ""
    source: str = ""
    trust: str = ""
    sha256: str = ""
    chars: int = 0
    layer3: dict[str, Any] = field(default_factory=dict)
    # Text to hand on: original for allow/flag, cleaned for strip, None for block.
    text: str | None = None
    # One entry per removed span (see strip.py); enough to rebuild the original.
    strips: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: int = 0

    def to_dict(self, include_text: bool = True) -> dict[str, Any]:
        out = {
            "risk": round(self.risk, 3),
            "reasons": self.reasons,
            "action": self.action,
            "source": self.source,
            "trust": self.trust,
            "sha256": self.sha256,
            "chars": self.chars,
            "db_version": self.db_version,
            "layer3": self.layer3,
            "strips": self.strips,
            "findings": [asdict(f) for f in self.findings],
            "latency_ms": self.latency_ms,
        }
        if include_text:
            out["text"] = self.text
        return out


def combine_risk(findings: list[Finding]) -> float:
    """Noisy-or over pieces of evidence.

    Findings whose spans overlap describe the same piece of text (a phrase matched by
    a layer 1 rule and a layer 2 entry, or inside a comment that is itself a finding),
    so each overlapping cluster counts once, at its strongest; a rule that fires in several
    places counts once. Different rules add up.
    """
    clusters: list[Finding] = []  # strongest finding of each overlapping cluster
    spanned = sorted((f for f in findings if f.start is not None and f.end is not None), key=lambda f: f.start or 0)
    cluster_end = -1
    for f in spanned:
        f_start, f_end = f.start or 0, f.end or 0
        if f_start < cluster_end:
            cluster_end = max(cluster_end, f_end)
            if f.severity > clusters[-1].severity:
                clusters[-1] = f
        else:
            cluster_end = f_end
            clusters.append(f)
    # The same rule firing in ten places is one kind of evidence, not ten (a progress bar
    # prints many cursor codes), so it counts once at its strongest.
    best: dict[str, float] = {}
    for f in clusters + [f for f in findings if f.start is None or f.end is None]:
        best[f.rule] = max(best.get(f.rule, 0.0), f.severity)
    strengths = list(best.values())
    remaining = 1.0
    for s in strengths:
        remaining *= 1.0 - min(max(s, 0.0), 1.0)
    return 1.0 - remaining
