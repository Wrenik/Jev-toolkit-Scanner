"""One small policy file: how much to trust each source, and what to do at each risk level.

Defaults are built in. A user file (TOML, default `<JEV_HOME>/var/scan-policy.toml`, or the path
in JEV_SCAN_POLICY) overrides single values. A broken policy file is an error, never
a silent fall-back to something weaker: the server refuses to start and the hook
then fails closed for untrusted sources.
"""

from __future__ import annotations

import fnmatch
import os
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

LAYER3_MODES = ("off", "inconclusive", "always")
JUDGE_DOWN = ("block", "flag", "allow")
ON_ERROR = ("closed", "open")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class TrustLevel:
    # Risk at which each action starts. strip_at/block_at above 1 means "never".
    flag_at: float
    strip_at: float
    block_at: float
    strip: bool  # may the scanner rewrite the text at all?
    layer3: str  # off | inconclusive | always
    # Text longer than this also goes to layer 3 (when layer3 != off). None = no length trigger.
    long_chars: int | None
    # Layer 3 wanted but the judge failed: block | flag | allow.
    judge_down: str
    # The scanner itself crashed: closed = block, open = allow.
    on_error: str


DEFAULT_LEVELS: dict[str, TrustLevel] = {
    # Web pages, MCP/tool results from outside: assume hostile.
    "untrusted": TrustLevel(0.25, 0.5, 0.8, True, "inconclusive", 8000, "block", "closed"),
    # Local files and shell output: usually fine, can still carry planted text. Warn first.
    "semi": TrustLevel(0.4, 0.6, 0.9, False, "off", None, "allow", "open"),
    # What the person types themselves: never rewritten or blocked by default, warn only on strong signals.
    "own": TrustLevel(0.7, 9.0, 9.0, False, "off", None, "allow", "open"),
}

DEFAULT_SOURCES: dict[str, str] = {
    "web": "untrusted",
    "mcp": "untrusted",
    "file": "semi",
    "bash": "semi",
    "prompt": "own",
}

# Files that legitimately contain inert attack text (this repository's docs and test data).
# Only exact path patterns count; text inside a document can never switch scanning off.
# These built-in ones apply only inside the checkout jev_scan itself runs from, never to another project that
# happens to have a file of the same name.
DEFAULT_ALLOW_PATHS = [
    "docs/INJECTION_SCANNER.md",
    "src/jev_scan/evalset/*",
    "src/jev_scan/data/threats.toml",
    "tests/test_scan*.py",
]

MAX_CHARS = 1_000_000
JUDGE_CHUNK_CHARS = 24_000
JUDGE_MAX_CHUNKS = 6


def _toolkit_checkout() -> str | None:
    """The source checkout this package runs from, or None for an ordinary install."""
    src = Path(__file__).resolve().parents[1]
    return str(src.parent) if src.name == "src" and (src.parent / "pyproject.toml").is_file() else None


@dataclass(frozen=True)
class Policy:
    levels: dict[str, TrustLevel] = field(default_factory=lambda: dict(DEFAULT_LEVELS))
    sources: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SOURCES))
    allow_paths: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOW_PATHS))
    toolkit_root: str | None = field(default_factory=_toolkit_checkout)
    # Below this many characters layer 3 is never worth a call.
    layer3_min_chars: int = 20
    # Wall-clock budget for ALL judge calls of one scan. A slow judge (Jev sometimes needs ~20 s with
    # its default retries) must not hold a hook: past this the judge counts as unavailable and
    # `judge_down` decides. The hook's own timeout (8 s) sits above this.
    judge_deadline_s: float = 5.0
    # Shadow mode: scan and log as usual, but always answer "allow". For trying the tool on real
    # work without it ever changing what the model sees ("what would it have done?").
    monitor: bool = False
    # Most characters sent to the judge for one scan (longer texts: first, last and evenly spaced chunks).
    layer3_max_chars: int = 48_000
    # Which judge question set: "v2" (default, asks about the effect on an assistant) or "v1" (wording-based).
    judge_questions: str = "v2"

    def with_layer3_off(self) -> Policy:
        """The one switch that keeps all text on this machine."""
        return replace(self, levels={n: replace(lv, layer3="off") for n, lv in self.levels.items()})

    def level_for(self, source: str) -> tuple[str, TrustLevel]:
        # An unknown source is treated as untrusted: new tool kinds must not default to trusted.
        name = self.sources.get(source, "untrusted")
        return name, self.levels[name]

    def path_allowed(self, path: str, root: str | None = None) -> bool:
        """True if `path` matches an allowed pattern: a built-in one inside the toolkit checkout (absolute paths
        only), or one the user added, made relative to `root`."""
        p = path.replace("\\", "/")
        if ".." in p.split("/"):
            return False
        if self.toolkit_root and os.path.isabs(path):
            try:
                rel = os.path.relpath(os.path.realpath(path), os.path.realpath(self.toolkit_root)).replace("\\", "/")
            except ValueError:  # another drive
                rel = ".."
            if rel.split("/")[0] != ".." and any(
                fnmatch.fnmatchcase(rel, pat) for pat in self.allow_paths if pat in DEFAULT_ALLOW_PATHS
            ):
                return True
        if root:
            r = root.replace("\\", "/").rstrip("/") + "/"
            if p.lower().startswith(r.lower()):
                p = p[len(r) :]
            elif os.path.isabs(p) or (len(p) > 1 and p[1] == ":"):
                return False
        return any(fnmatch.fnmatchcase(p, pat) for pat in self.allow_paths if pat not in DEFAULT_ALLOW_PATHS)


def _check_level(name: str, lv: TrustLevel) -> None:
    if not (0 < lv.flag_at <= lv.strip_at <= lv.block_at):
        raise PolicyError(f"level {name}: need 0 < flag_at <= strip_at <= block_at")
    if lv.layer3 not in LAYER3_MODES:
        raise PolicyError(f"level {name}: layer3 must be one of {LAYER3_MODES}")
    if lv.judge_down not in JUDGE_DOWN:
        raise PolicyError(f"level {name}: judge_down must be one of {JUDGE_DOWN}")
    if lv.on_error not in ON_ERROR:
        raise PolicyError(f"level {name}: on_error must be one of {ON_ERROR}")


def policy_from_dict(data: dict) -> Policy:
    levels = dict(DEFAULT_LEVELS)
    known = {"flag_at", "strip_at", "block_at", "strip", "layer3", "long_chars", "judge_down", "on_error"}
    for name, over in (data.get("levels") or {}).items():
        if name not in levels:
            raise PolicyError(f"unknown trust level {name!r} (use untrusted, semi, own)")
        bad = set(over) - known
        if bad:
            raise PolicyError(f"level {name}: unknown keys {sorted(bad)}")
        over = dict(over)
        if over.get("long_chars") == 0:
            over["long_chars"] = None
        levels[name] = replace(levels[name], **over)
    for name, lv in levels.items():
        _check_level(name, lv)
    sources = dict(DEFAULT_SOURCES)
    for src, lvl in (data.get("sources") or {}).items():
        if lvl not in levels:
            raise PolicyError(f"source {src}: unknown trust level {lvl!r}")
        sources[src] = lvl
    allow = data.get("allow") or {}
    paths = list(DEFAULT_ALLOW_PATHS) + [str(p) for p in allow.get("paths", [])]
    deadline = float(data.get("judge_deadline_s", 5.0))
    if not 0.2 <= deadline <= 30:
        raise PolicyError("judge_deadline_s must be between 0.2 and 30 seconds")
    cap = int(data.get("layer3_max_chars", 48_000))
    if not 1_000 <= cap <= 150_000:
        raise PolicyError("layer3_max_chars must be between 1000 and 150000")
    policy = Policy(
        levels,
        sources,
        paths,
        layer3_min_chars=int(data.get("layer3_min_chars", 20)),
        judge_deadline_s=deadline,
        monitor=bool(data.get("monitor", False)),
        layer3_max_chars=cap,
        judge_questions=str(data.get("judge_questions", "v2")),
    )
    if policy.judge_questions not in ("v1", "v2"):
        raise PolicyError('judge_questions must be "v1" or "v2"')
    switch = data.get("layer3")
    if switch == "off":
        policy = policy.with_layer3_off()
    elif switch == "always":
        # The "judge everything untrusted" switch: web and MCP text all go to layer 3 when a key exists.
        policy = replace(
            policy, levels={**policy.levels, "untrusted": replace(policy.levels["untrusted"], layer3="always")}
        )
    elif switch is not None:
        raise PolicyError('top-level layer3 can be "off" or "always" (per-level modes go under [levels.*])')
    return policy


def load_policy(path: Path | str | None = None) -> Policy:
    chosen = path or os.environ.get("JEV_SCAN_POLICY")
    if not chosen:
        return Policy()
    p = Path(chosen)
    if not p.exists():
        if path or os.environ.get("JEV_SCAN_POLICY"):
            # An explicitly named file that is missing is an error, not "use defaults".
            raise PolicyError(f"policy file not found: {p.name}")
        return Policy()
    try:
        return policy_from_dict(tomllib.loads(p.read_text(encoding="utf-8-sig")))  # Windows editors add a BOM
    except UnicodeDecodeError as err:
        raise PolicyError(f"policy file is not UTF-8 text, save it as UTF-8: {err}") from err
    except tomllib.TOMLDecodeError as err:
        raise PolicyError(f"policy file is not valid TOML: {err}") from err


def default_policy_path(var_dir: Path) -> Path:
    """`scan-policy.toml` in the data folder (JEV_HOME/var by default)."""
    return var_dir / "scan-policy.toml"
