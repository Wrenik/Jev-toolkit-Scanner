"""`python -m jev_scan scan --explain`: why did this text get this action?"""

from __future__ import annotations

from .policy import TrustLevel
from .strip import strippable_spans
from .types import Finding, ScanResult, combine_risk

LAYER_NAMES = {1: "layer 1, deterministic", 2: "layer 2, known threats", 3: "layer 3, judge"}


def _excerpt(text: str, f: Finding, n: int = 60) -> str:
    if f.start is None or f.end is None:
        return ""
    s = " ".join(text[f.start : f.end].split())
    s = s if len(s) <= n else s[: n - 1] + "..."
    return " on '" + s.encode("unicode_escape").decode("ascii") + "'"


def explain(text: str, result: ScanResult, lv: TrustLevel) -> str:
    lines = [
        f"{result.action.upper()}  risk {result.risk:.2f}   source={result.source} trust={result.trust}   "
        f"(this trust level: flag from {lv.flag_at}, strip from {lv.strip_at}, block from {lv.block_at}; "
        f"strip {'allowed' if lv.strip else 'off'}, layer 3 {lv.layer3})",
        "",
    ]
    for layer in (1, 2, 3):
        fs = [f for f in result.findings if f.layer == layer]
        lines.append(f"{LAYER_NAMES[layer]}: risk {combine_risk(fs):.2f}, {len(fs)} finding(s)")
        for f in sorted(fs, key=lambda f: -f.severity):
            where = f" at {f.start}-{f.end}" if f.start is not None else ""
            tags = [t for t, on in (("strippable", f.strippable), ("quoted example", f.mention)) if on]
            lines.append(
                f"    {f.rule} {f.severity:.2f}{where}{_excerpt(text, f)}  {'[' + ', '.join(tags) + ']' if tags else ''}".rstrip()
            )
            lines.append(f"        {f.message}" + (f"   (source: {f.source})" if f.source else ""))
    l3 = result.layer3
    lines.append("")
    lines.append(
        f"layer 3 status: {l3.get('status', 'off')}" + "".join(f", {k}={v}" for k, v in l3.items() if k != "status")
    )
    lines.append("")
    lines.append("how the action was chosen:")
    if result.risk < lv.flag_at:
        lines.append(f"  risk {result.risk:.2f} is below {lv.flag_at}: allow.")
    else:
        spans = strippable_spans(result.findings)
        if result.action == "strip":
            lines.append(
                f"  {len(spans)} removable span(s); everything else is below {lv.flag_at} and the cleaned text re-scans clean: strip."
            )
        else:
            if not lv.strip:
                lines.append("  stripping is off for this trust level.")
            elif not spans:
                lines.append(
                    "  nothing here can be cut out on its own (no hidden/encoded span), so strip is not possible."
                )
            elif result.risk < lv.strip_at:
                lines.append(f"  risk is below the strip level {lv.strip_at}.")
            else:
                lines.append(
                    "  stripping was tried but suspicious content remains outside the removable spans (or appears once they are gone)."
                )
            lines.append(
                f"  risk {result.risk:.2f} is {'at or above' if result.risk >= lv.block_at else 'below'} the block level {lv.block_at}: {result.action}."
            )
    return "\n".join(lines)
