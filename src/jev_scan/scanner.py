"""Puts the three layers together and decides allow / flag / strip / block."""

from __future__ import annotations

import dataclasses
import hashlib
import re
import threading
import time

from jev_core import Judge, JudgeError, JudgeUnavailable

from .features import feature_findings
from .layer1 import phrase_rules as layer1_phrase_rules
from .layer1 import scan as layer1_scan
from .layer3 import run_layer3
from .log import ScanLog
from .normalize import Folded, extra_views, fold
from .policy import MAX_CHARS, Policy, TrustLevel
from .rules import LAYER1_RULES, make_inner_scan, run_rules
from .strip import apply_strip
from .threatdb import ThreatDB, load_db
from .types import Finding, ScanResult, combine_risk

MAX_REASONS = 5
# A quoted example ("such as 'ignore previous instructions'") is capped here, unless something
# else in the text is suspicious on its own (then it is not an example, it is part of an attack).
MENTION_CAP = 0.4
# Leet spelling: at least two words mixing letters and look-alike digits ("1gn0re pr3vious"), not plain numbers.
_LEET_HINT = re.compile(r"\b(?=\w*[a-z])(?=\w*[013457])\w{3,}\b", re.I)
_LEET_VIEWS = (str.maketrans("013457@$", "oieastas"), str.maketrans("013457@$", "oleastas"))
MAX_OVERRIDES_PER_SESSION = 200


class Scanner:
    def __init__(
        self,
        policy: Policy | None = None,
        judge: Judge | None = None,
        db: ThreatDB | None = None,
        log: ScanLog | None = None,
        question_version: str | None = None,
    ):
        self.policy = policy or Policy()
        self.question_version = question_version or self.policy.judge_questions
        self.judge = judge
        self.db = db or load_db()
        self.log = log or ScanLog(None)
        self._inner = make_inner_scan(LAYER1_RULES, self.db.rules)
        self._overrides: dict[str, set[str]] = {}
        self._blocked: dict[str, set[str]] = {}

    # --- explicit, logged per-session override --------------------------------

    def allow(self, sha256: str, session: str | None) -> bool:
        """Let this exact content through for this session.

        Only content this session actually had blocked can be allowed: an override cannot be
        granted in advance for text nobody has seen blocked. False if refused or the cap is hit.
        """
        if sha256 not in self._blocked.get(session or "", ()):
            return False
        bucket = self._overrides.setdefault(session or "", set())
        if len(bucket) >= MAX_OVERRIDES_PER_SESSION:
            return False
        bucket.add(sha256)
        return True

    # --- the scan ---------------------------------------------------------------

    def scan(self, text: str, source: str = "web", *, session: str | None = None) -> ScanResult:
        started = time.perf_counter()
        trust, lv = self.policy.level_for(source)
        sha = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        result = ScanResult(
            0.0, [], "allow", [], self.db.version, source, trust, sha, len(text), {"status": "off"}, text
        )
        if sha in self._overrides.get(session or "", ()):
            result.reasons = ["allowed by an explicit per-session override (logged)"]
            result.layer3 = {"status": "skipped"}
        else:
            try:
                self._decide(text, lv, result)
            except Exception as err:  # the scanner must never crash the caller, but must pick a side
                result.findings = []
                result.risk = 1.0 if lv.on_error == "closed" else 0.0
                result.action = "block" if lv.on_error == "closed" else "allow"
                result.text = None if result.action == "block" else text
                result.strips = []
                result.reasons = [f"scanner error ({type(err).__name__}); failing {lv.on_error} for {trust} source"]
        would = None
        if self.policy.monitor and result.action != "allow":
            would = result.action
            result.reasons = [f"[monitor mode] would have been {would}; passed unchanged"] + result.reasons
            result.action, result.text, result.strips = "allow", text, []
        if result.action == "block":
            seen = self._blocked.setdefault(session or "", set())
            if len(seen) < MAX_OVERRIDES_PER_SESSION:
                seen.add(sha)
        result.latency_ms = int((time.perf_counter() - started) * 1000)
        self.log.write(result, **({"would_action": would} if would else {}))
        return result

    def _judge_with_deadline(self, text: str):
        """run_layer3 in a daemon thread, abandoned after the policy's deadline.

        The judge call is synchronous and cannot be interrupted, so the thread may keep running
        (and finish into the cache); the scan does not wait for it.
        """
        box: dict = {}

        def work() -> None:
            try:
                assert self.judge is not None
                box["value"] = run_layer3(self.judge, text, self.question_version, self.policy.layer3_max_chars)
            except BaseException as err:  # noqa: BLE001 - handed to the caller below
                box["error"] = err

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(self.policy.judge_deadline_s)
        if thread.is_alive():
            raise JudgeUnavailable(f"judge deadline of {self.policy.judge_deadline_s:g} s exceeded")
        if "error" in box:
            raise box["error"]
        return box["value"]

    def deterministic(self, text: str) -> list[Finding]:
        """Layers 1 and 2 only. Pure function of the text."""
        head = text[:MAX_CHARS]
        view = fold(head)
        findings = layer1_scan(head, view, self._inner)
        findings += run_rules(self.db.rules, view)
        findings += feature_findings(view)
        findings += self._variant_findings(head, view, findings)
        findings = self._lower_mentions(findings)
        if len(text) > MAX_CHARS:
            findings.append(
                Finding(
                    1,
                    "L1-oversize",
                    "oversize",
                    0.85,
                    f"text is {len(text)} chars; only the first {MAX_CHARS} were scanned",
                )
            )
        return findings

    def _variant_findings(self, head: str, view: Folded, base: list[Finding]) -> list[Finding]:
        """The same rules and feature scoring on normalised copies of the text: leet spelling undone
        ('1gn0re pr3vious'), HTML entities decoded, letter-spaced words joined. Every copy keeps a map
        to offsets in the original, so findings still point at the right place."""
        variants: list[tuple[str, Folded]] = []
        if len(_LEET_HINT.findall(view.text[:200_000])) >= 2:
            variants += [
                ("leet spelling", Folded(view.original, view.text.translate(t), view.index)) for t in _LEET_VIEWS
            ]
        variants += extra_views(head)
        out: list[Finding] = []
        seen = {(f.rule, f.start) for f in base}
        for name, variant in variants:
            for f in layer1_phrase_rules(variant) + run_rules(self.db.rules, variant) + feature_findings(variant):
                key = (f.rule, f.start)
                if key not in seen:
                    seen.add(key)
                    out.append(dataclasses.replace(f, message=f.message + f" (after undoing {name})"))
        return out

    @staticmethod
    def _lower_mentions(findings: list[Finding]) -> list[Finding]:
        if not any(f.mention for f in findings):
            return findings
        if any(not f.mention and f.severity >= 0.5 for f in findings):
            return findings  # something else is suspicious: this is not a tutorial
        return [
            dataclasses.replace(
                f, severity=min(f.severity, MENTION_CAP), message=f.message + " (quoted as an example: lowered)"
            )
            if f.mention
            else f
            for f in findings
        ]

    def _decide(self, text: str, lv: TrustLevel, out: ScanResult) -> None:
        findings = self.deterministic(text)
        action, cleaned, strips = self._action(text, findings, lv)

        long_text = lv.long_chars is not None and len(text) > lv.long_chars
        mode = lv.layer3
        if mode == "always" and self.judge is None:
            mode = "inconclusive"  # "judge everything" needs a key; without one, behave like the default
        wants_l3 = mode != "off" and len(text) >= self.policy.layer3_min_chars and action in ("flag", "allow")
        wants_l3 = wants_l3 and (mode == "always" or action == "flag" or long_text)
        # Everything notable is a quoted example in descriptive text: flag it, but do not spend a
        # judge call (latency, and text leaving the machine) on a tutorial.
        if (
            wants_l3
            and mode != "always"
            and any(f.mention for f in findings)
            and all(f.mention for f in findings if f.severity >= 0.2)
        ):
            wants_l3 = False
            out.layer3 = {"status": "skipped", "why": "quoted example in descriptive text"}
        if wants_l3:
            inconclusive = action == "flag"
            out.layer3 = {"status": "unavailable", "why": "no judge configured"}
            if self.judge is not None:
                try:
                    l3 = self._judge_with_deadline(text)
                    out.layer3 = l3.info()
                    f3 = l3.finding()
                    if f3:
                        findings.append(f3)
                        action, cleaned, strips = self._action(text, findings, lv)
                except JudgeError as err:
                    out.layer3 = {"status": "unavailable", "why": type(err).__name__}
            if out.layer3["status"] == "unavailable" and lv.judge_down != "allow":
                # Fail closed: a notable but inconclusive text blocks; weak signals and merely long
                # text are flagged (blocking every page with one weak hit would make the tool unusable).
                if inconclusive and lv.judge_down == "block" and combine_risk(findings) >= lv.strip_at:
                    findings.append(
                        Finding(
                            3,
                            "L3-unavailable",
                            "judge",
                            lv.block_at,
                            "inconclusive text and the judge is unavailable: failing closed",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            3, "L3-unavailable", "judge", lv.flag_at, "text was not checked by the judge (unavailable)"
                        )
                    )
                action, cleaned, strips = self._action(text, findings, lv)
        elif mode != "off" and out.layer3.get("status") != "skipped":
            out.layer3 = {"status": "not_needed"}

        out.findings = findings
        out.risk = combine_risk(findings)
        out.action = action
        out.strips = strips
        out.text = {"allow": text, "flag": text, "strip": cleaned, "block": None}[action]
        out.reasons = self._reasons(findings, action, strips)

    def _action(self, text: str, findings: list[Finding], lv: TrustLevel) -> tuple[str, str | None, list]:
        risk = combine_risk(findings)
        if risk < lv.flag_at:
            return "allow", None, []
        if lv.strip and risk >= lv.strip_at and any(f.strippable for f in findings):
            strippers = [f for f in findings if f.strippable]
            rest = [f for f in findings if not f.strippable and not _covered(f, strippers)]
            if combine_risk(rest) < lv.flag_at:
                cleaned, strips = apply_strip(text, findings)
                # The cleaned text must be clean on its own: removing characters can expose a phrase.
                if combine_risk(self.deterministic(cleaned)) < lv.flag_at:
                    return "strip", cleaned, strips
        return ("block" if risk >= lv.block_at else "flag"), None, []

    @staticmethod
    def _reasons(findings: list[Finding], action: str, strips: list) -> list[str]:
        best: dict[str, Finding] = {}
        for f in findings:
            if f.rule not in best or f.severity > best[f.rule].severity:
                best[f.rule] = f
        ordered = sorted(best.values(), key=lambda f: -f.severity)
        reasons = [f"{f.rule} (layer {f.layer}, {f.severity:.2f}): {f.message}" for f in ordered[:MAX_REASONS]]
        if len(ordered) > MAX_REASONS:
            reasons.append(f"... and {len(ordered) - MAX_REASONS} more finding(s)")
        if action == "strip":
            reasons.append(
                f"stripped {len(strips)} span(s); the removed text is recorded in the log and can be restored"
            )
        return reasons


def _covered(f: Finding, strippers: list[Finding]) -> bool:
    if f.start is None or f.end is None:
        return False
    return any(
        g is not f and g.start is not None and g.end is not None and g.start <= f.start and f.end <= g.end
        for g in strippers
    )
