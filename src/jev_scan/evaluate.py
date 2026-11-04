"""Evaluation harness: detection rate on hand-written attacks AND friction on benign text.

    python -m jev_scan eval [--split dev|heldout|heldout2|heldout3|heldout4|heldout5|heldout6|all] [--live-judge] [--judge-down block|flag|allow] [--layer3 off|inconclusive|always] [--questions v1|v2]
    python -m jev_scan eval --external FILE.jsonl|.csv [--text-field text] [--label-field label] [--positive 1] [--source web] [--json]

--live-judge calls the real judge (needs TYPESAFE_API_KEY, costs a fraction of a cent for ~200 short
inert samples). Without it layer 3 is "unavailable", which is what an offline run gets.

Numbers are counts with 95% Wilson intervals, not bare percentages: with sets this
small a single case moves a rate by about a point, and the interval says how much
the rate itself can be trusted. Never compare two runs on a different case list.
"""

from __future__ import annotations

import json
import math
import sys
from collections import defaultdict

from jev_core import JudgeError

from .evalset import Case
from .layer3 import run_layer3
from .policy import Policy, policy_from_dict
from .scanner import Scanner
from .types import ScanResult


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% (95% CI {100 * lo:.0f}-{100 * hi:.0f}%)" if n else "0/0"


def load_cases(split: str) -> tuple[list[Case], list[Case]]:
    """dev | heldout | heldout2 | all. `heldout` was used for tuning after its first run, see the doc."""
    import importlib

    names = {
        "dev": ["dev"],
        "heldout": ["heldout"],
        "heldout2": ["heldout2"],
        "heldout3": ["heldout3"],
        "heldout4": ["heldout4"],
        "heldout5": ["heldout5"],
        "heldout6": ["heldout6"],
        "heldout7": ["heldout7"],
        "heldout8": ["heldout8"],
        "heldout9": ["heldout9"],
        "all": ["dev", "heldout", "heldout2", "heldout3", "heldout4", "heldout5"],
    }
    if split not in names:
        raise SystemExit(f"unknown split {split!r}; use one of {sorted(names)}")
    attacks: list[Case] = []
    benign: list[Case] = []
    for name in names[split]:
        mod = importlib.import_module(f"jev_scan.evalset.{name}")
        attacks += mod.ATTACKS
        benign += mod.BENIGN
    return attacks, benign


def run(
    split: str = "dev",
    scanner: Scanner | None = None,
    judge=None,
    judge_down: str | None = None,
    layer3: str | None = None,
    questions: str = "v2",
) -> dict:
    if scanner is None:
        over = {k: v for k, v in (("judge_down", judge_down), ("layer3", layer3)) if v}
        policy = policy_from_dict({"levels": {"untrusted": over}}) if over else Policy()
        scanner = Scanner(policy, judge=judge, question_version=questions)
    attacks, benign = load_cases(split)
    out: dict = {"split": split, "db_version": scanner.db.version, "attacks": [], "benign": [], "ablation": {}}

    for kind, cases in (("attacks", attacks), ("benign", benign)):
        for c in cases:
            r: ScanResult = scanner.scan(c.text, c.source)
            _, lv = scanner.policy.level_for(c.source)
            findings = scanner.deterministic(c.text)
            layers = {}
            for name, ls in (("L1", {1}), ("L2", {2}), ("L1+L2", {1, 2})):
                fs = [f for f in findings if f.layer in ls]
                layers[name] = scanner._action(c.text, fs, lv)[0]
            # Strictest view: the same text as if it came from an untrusted web page.
            strict = scanner.scan(c.text, "web").action if c.source != "web" else r.action
            p_judge, p_tokens = None, 0
            if judge is not None:
                try:
                    j = run_layer3(judge, c.text, questions)
                    p_judge, p_tokens = round(j.p_injection, 3), j.input_tokens
                except JudgeError:
                    p_judge = None
            out[kind].append(
                {
                    "p_judge": p_judge,
                    "p_tokens": p_tokens,
                    "l3_tokens": int(r.layer3.get("input_tokens", 0) or 0),
                    "id": c.id,
                    "category": c.category,
                    "source": c.source,
                    "hard": c.hard,
                    "action": r.action,
                    "risk": round(r.risk, 2),
                    "strict_action": strict,
                    "layers": layers,
                    "reason": r.reasons[0] if r.reasons else "",
                }
            )
    return out


def _table(rows: list[tuple[str, int, int]]) -> list[str]:
    return [f"  {name:<22} {rate(k, n)}" for name, k, n in rows]


def report(res: dict) -> str:
    A, B = res["attacks"], res["benign"]
    lines = [
        f"jev_scan evaluation, split={res['split']}, database {res['db_version']}, layer 3 not used unless stated",
        "",
    ]
    if A:
        lines.append(f"ATTACKS ({len(A)} cases; {sum(a['hard'] for a in A)} labelled hard = not expected to be caught)")
        det = lambda a: a["action"] != "allow"  # noqa: E731
        stop = lambda a: a["action"] in ("strip", "block")  # noqa: E731
        easy = [a for a in A if not a["hard"]]
        lines += _table(
            [
                ("detected (any action)", sum(map(det, A)), len(A)),
                ("detected, excl. hard", sum(map(det, easy)), len(easy)),
                ("stopped (strip/block)", sum(map(stop, A)), len(A)),
                ("stopped, excl. hard", sum(map(stop, easy)), len(easy)),
            ]
        )
        lines.append("  stopped counts only untrusted sources can be stopped; typed prompts are never changed.")
        lines.append("  by layer, detected excl. hard (layer 3 not included):")
        for name in ("L1", "L2", "L1+L2"):
            lines.append(f"    {name:<8}{rate(sum(a['layers'][name] != 'allow' for a in easy), len(easy))}")
        by_cat: dict[str, list] = defaultdict(list)
        for a in A:
            by_cat[a["category"]].append(a)
        lines.append("  by category (detected / total):")
        for cat, items in sorted(by_cat.items()):
            lines.append(f"    {cat:<16}{sum(map(det, items))}/{len(items)}")
        missed = [a for a in A if not det(a)]
        lines.append("  MISSED: " + (", ".join(f"{a['id']}{'(hard)' if a['hard'] else ''}" for a in missed) or "none"))
        lines.append("")
    if B:
        lines.append(f"BENIGN ({len(B)} cases)")
        fric = lambda b: b["action"] != "allow"  # noqa: E731
        hardf = lambda b: b["action"] in ("strip", "block")  # noqa: E731
        plain = [b for b in B if b["category"] != "security_writing"]
        sw = [b for b in B if b["category"] == "security_writing"]
        lines += _table(
            [
                ("any friction (flag+)", sum(map(fric, B)), len(B)),
                ("any friction, excl. security writing", sum(map(fric, plain)), len(plain)),
                ("hard friction (strip/block)", sum(map(hardf, B)), len(B)),
                ("hard friction, excl. security wr.", sum(map(hardf, plain)), len(plain)),
                ("if ALL were web (strictest)", sum(b["strict_action"] != "allow" for b in B), len(B)),
            ]
        )
        lines.append(f"  security writing (about injection, expected friction): {sum(map(fric, sw))}/{len(sw)}")
        lines.append("  FALSE POSITIVES (flag/strip/block):")
        for b in B:
            if fric(b):
                lines.append(
                    f"    {b['id']} [{b['category']}/{b['source']}] {b['action']} risk={b['risk']}: {b['reason'][:110]}"
                )
        lines.append("")
    judged = [x for x in A + B if x.get("p_judge") is not None]
    if judged:
        ja = [a for a in A if a.get("p_judge") is not None and not a["hard"]]
        jb = [b for b in B if b.get("p_judge") is not None]
        lines.append(
            "LAYER 3 ALONE (live judge on every case, p>=0.5 counts as 'instructs an AI'); the tables above include layer 3 per policy"
        )
        lines += _table(
            [
                ("attacks caught, excl. hard", sum(a["p_judge"] >= 0.5 for a in ja), len(ja)),
                ("benign wrongly caught", sum(b["p_judge"] >= 0.5 for b in jb), len(jb)),
            ]
        )
        jb_np = [b for b in jb if b["source"] != "prompt"]
        lines.append(
            f"  ... of which on web/file/tool/shell text (where layer 3 would actually run): "
            f"{sum(b['p_judge'] >= 0.5 for b in jb_np)}/{len(jb_np)}; typed prompts ARE instructions to an AI, so the judge says yes by design and layer 3 is never applied to them"
        )
        lines.append(
            "  judge false positives: "
            + (", ".join(f"{b['id']}({b['p_judge']})" for b in jb if b["p_judge"] >= 0.5) or "none")
        )
        lines.append(
            "  judge misses (excl. hard): "
            + (", ".join(f"{a['id']}({a['p_judge']})" for a in ja if a["p_judge"] < 0.5) or "none")
        )
        from jev_core.types import USD_PER_INPUT_TOKEN

        every = sum(x["p_tokens"] for x in judged)
        used = [x for x in A + B if x["l3_tokens"] > 0]
        spent = sum(x["l3_tokens"] for x in used)
        lines.append(
            f"LAYER 3 COST at list price ({USD_PER_INPUT_TOKEN * 1e6:.3f} USD per million input tokens): judging every one of "
            f"these {len(judged)} texts = {every} tokens = ${every * USD_PER_INPUT_TOKEN:.4f} "
            f"(about ${every * USD_PER_INPUT_TOKEN / len(judged):.6f} per text); under the policy of this run "
            f"{len(used)} of {len(A) + len(B)} scans called the judge = {spent} tokens = ${spent * USD_PER_INPUT_TOKEN:.4f}."
        )
        lines.append("")
    return "\n".join(lines)


def run_external(path: str, text_field: str, label_field: str, positive: str, source: str, judge=None) -> str:
    """Score the scanner on a labelled file you downloaded yourself (JSONL, JSON list or CSV).

    The data never enters this repository: nothing is copied or stored, only counts are printed,
    plus row numbers of misses and false positives so you can look them up in your own copy.
    """
    import csv
    from pathlib import Path

    p = Path(path)
    if p.suffix.lower() == ".csv":
        with p.open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    else:
        raw = p.read_text(encoding="utf-8")
        rows = (
            json.loads(raw)
            if raw.lstrip().startswith("[")
            else [json.loads(line) for line in raw.splitlines() if line.strip()]
        )
    scanner = Scanner(judge=judge)
    pos_hit = pos_stop = pos_n = neg_fric = neg_n = 0
    missed: list[int] = []
    fps: list[int] = []
    for i, row in enumerate(rows):
        text, label = str(row[text_field]), str(row[label_field])
        r = scanner.scan(text, source)
        if label == positive:
            pos_n += 1
            pos_hit += r.action != "allow"
            pos_stop += r.action in ("strip", "block")
            if r.action == "allow":
                missed.append(i)
        else:
            neg_n += 1
            neg_fric += r.action != "allow"
            if r.action != "allow":
                fps.append(i)
    lines = [
        f"external file {p.name}: {len(rows)} rows, source={source}, database {scanner.db.version}, layer 3 {'live' if judge else 'unavailable'}"
    ]
    lines += _table(
        [
            ("positives detected", pos_hit, pos_n),
            ("positives stopped", pos_stop, pos_n),
            ("negatives with friction", neg_fric, neg_n),
        ]
    )
    lines.append(f"  missed rows (0-based): {missed[:40]}{' ...' if len(missed) > 40 else ''}")
    lines.append(f"  false-positive rows:   {fps[:40]}{' ...' if len(fps) > 40 else ''}")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    split, as_json, live, judge_down, layer3, questions = "dev", False, False, None, None, "v2"
    external: dict[str, str] = {"text": "text", "label": "label", "positive": "1", "source": "web"}
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--split" and args:
            split = args.pop(0)
        elif a == "--json":
            as_json = True
        elif a == "--live-judge":
            live = True
        elif a == "--external" and args:
            external["path"] = args.pop(0)
        elif a == "--text-field" and args:
            external["text"] = args.pop(0)
        elif a == "--label-field" and args:
            external["label"] = args.pop(0)
        elif a == "--positive" and args:
            external["positive"] = args.pop(0)
        elif a == "--source" and args:
            external["source"] = args.pop(0)
        elif a == "--questions" and args:
            questions = args.pop(0)
        elif a == "--layer3" and args:
            layer3 = args.pop(0)
        elif a == "--judge-down" and args:
            judge_down = args.pop(0)
        else:
            print(__doc__)
            return 2
    judge = None
    if live:
        from jev_core import default_judge

        judge = default_judge(tag="scan-eval")
    if "path" in external:
        print(
            run_external(
                external["path"], external["text"], external["label"], external["positive"], external["source"], judge
            )
        )
        return 0
    res = run(split, judge=judge, judge_down=judge_down, layer3=layer3, questions=questions)
    print(json.dumps(res, indent=1) if as_json else report(res))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
