"""Append-only JSONL decision log. Holds hashes and rule ids, never the scanned text.

The one exception is the escaped text of spans that stripping removed (that is what
makes a strip undoable); `log_removed=False` turns even that off.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from .types import ScanResult


class ScanLog:
    def __init__(self, path: Path | None, log_removed: bool = True):
        self.path = path
        self.log_removed = log_removed
        self._lock = threading.Lock()

    def write(self, result: ScanResult, **extra: Any) -> None:
        if self.path is None:
            return
        strips = result.strips
        if not self.log_removed:
            strips = [{k: v for k, v in s.items() if k != "removed_escaped"} for s in strips]
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "source": result.source,
            "trust": result.trust,
            "sha256": result.sha256,
            "chars": result.chars,
            "risk": round(result.risk, 3),
            "action": result.action,
            "rules": sorted({f.rule for f in result.findings}),
            "db_version": result.db_version,
            "layer3": result.layer3,
            "strips": strips,
            "latency_ms": result.latency_ms,
            **extra,
        }
        line = json.dumps(record, ensure_ascii=True)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def write_override(self, sha256: str, session: str | None, accepted: bool) -> None:
        """An explicit "let this through" from the person. Logged like any other decision."""
        if self.path is None:
            return
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": "user_override",
            "sha256": sha256,
            "session": session,
            "accepted": accepted,
        }
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
