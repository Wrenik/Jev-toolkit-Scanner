"""Layer 2: the versioned known-threat database.

The shipped database is `data/threats.toml`. A user can add entries of their own
in a second file (same format); ids must not collide with shipped ones, and every
entry needs a source and a licence, so provenance is never optional.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .normalize import fold
from .rules import Rule

DEFAULT_PATH = Path(__file__).parent / "data" / "threats.toml"
REQUIRED = ("id", "category", "severity", "pattern", "description", "source", "licence", "added")
_VERSION = re.compile(r"^\d{4}\.\d{1,2}\.\d+$")


class ThreatDBError(ValueError):
    """The database is malformed. Callers treat this as fatal rather than scan with a partial DB."""


@dataclass
class ThreatDB:
    version: str
    sha256: str
    rules: list[Rule]
    entries: list[dict] = field(default_factory=list)

    def selftest(self) -> list[str]:
        """Run every entry's own examples; returns failure descriptions (empty = all good)."""
        failures: list[str] = []
        by_id = {e["id"]: e for e in self.entries}
        for rule in self.rules:
            entry = by_id[rule.id]
            for s in entry.get("should_match", []):
                if not rule.pattern.search(fold(s).text):
                    failures.append(f"{rule.id}: should match but does not: {s!r}")
            for s in entry.get("should_not", []):
                if rule.pattern.search(fold(s).text):
                    failures.append(f"{rule.id}: should NOT match but does: {s!r}")
        return failures


def _parse(path: Path) -> tuple[str, list[dict], bytes]:
    raw = path.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as err:
        raise ThreatDBError(f"{path.name}: not valid TOML: {err}") from err
    return str(data.get("db_version", "")), list(data.get("entry", [])), raw


def load_db(extra_paths: list[Path] | None = None, path: Path | None = None) -> ThreatDB:
    base_version, entries, raw = _parse(path or DEFAULT_PATH)
    if not _VERSION.match(base_version):
        raise ThreatDBError(f"db_version {base_version!r} must look like 2026.11.1")
    digest = hashlib.sha256(raw)
    version = base_version
    for extra in extra_paths or []:
        if extra.exists():
            _, more, raw_more = _parse(extra)
            entries += more
            digest.update(raw_more)
            version += "+local"
    rules: list[Rule] = []
    seen: set[str] = set()
    for e in entries:
        missing = [k for k in REQUIRED if not e.get(k) and e.get(k) != 0]
        if missing:
            raise ThreatDBError(f"entry {e.get('id', '?')}: missing {', '.join(missing)}")
        if e["id"] in seen:
            raise ThreatDBError(f"duplicate entry id {e['id']}")
        seen.add(e["id"])
        sev = e["severity"]
        if not isinstance(sev, (int, float)) or not 0 < sev <= 1:
            raise ThreatDBError(f"entry {e['id']}: severity must be in (0, 1]")
        try:
            pattern = re.compile(e["pattern"])
        except re.error as err:
            raise ThreatDBError(f"entry {e['id']}: bad pattern: {err}") from err
        rules.append(
            Rule(
                e["id"],
                e["category"],
                float(sev),
                pattern,
                e["description"],
                e["source"],
                layer=2,
                negatable=bool(e.get("negatable", False)),
            )
        )
    return ThreatDB(version, digest.hexdigest()[:16], rules, entries)
