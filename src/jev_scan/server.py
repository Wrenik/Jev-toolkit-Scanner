"""Local HTTP server the Claude Code mod asks before text reaches the model.

Same hardening as jev_router: binds to 127.0.0.1 only, every request needs the
header `X-Jev-Scan: 1` (a web page cannot add it without a CORS preflight, which
this server never approves) and a matching Host header (DNS rebinding).

Endpoints: GET /health, POST /scan, POST /allow, POST /shutdown.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from jev_core import JudgeConfigError, default_judge
from jev_core.config import var_path
from jev_core.localserver import GuardedHandler

from .log import ScanLog
from .policy import Policy, default_policy_path, load_policy
from .scanner import Scanner

DEFAULT_PORT = 8766
HEADER = "X-Jev-Scan"
MAX_BODY_BYTES = 8_000_000
_SOURCE_DIRS = [Path(__file__).parent, Path(__file__).parent.parent / "jev_core"]


def code_version() -> str:
    digest = hashlib.sha256()
    for folder in _SOURCE_DIRS:
        for path in sorted(folder.glob("*.py")) + sorted(folder.glob("data/*.toml")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def handle_scan(scanner: Scanner, body: dict[str, Any], root: str | None) -> dict[str, Any]:
    text = body.get("text")
    if not isinstance(text, str):
        return {"ok": False, "error": "text must be a string"}
    source = str(body.get("source", "web"))
    session = body.get("session") if isinstance(body.get("session"), str) else None
    path = body.get("path")
    if source == "file" and isinstance(path, str) and scanner.policy.path_allowed(path, root):
        # Inert attack text lives in this project's own docs and test data. Only the PATH decides.
        return {
            "ok": True,
            "action": "allow",
            "risk": 0.0,
            "reasons": ["file is on the policy path allowlist"],
            "source": source,
            "allowlisted": True,
        }
    result = scanner.scan(text, source, session=session)
    out = result.to_dict(include_text=result.action == "strip")
    out["ok"] = True
    # The mod remembers this for the next session, so it knows what to do if the server is down then.
    out["on_error"] = {src: scanner.policy.level_for(src)[1].on_error for src in scanner.policy.sources}
    return out


def make_handler(scanner: Scanner, root: str | None) -> type[BaseHTTPRequestHandler]:
    started_version = code_version()
    on_error = {src: scanner.policy.level_for(src)[1].on_error for src in scanner.policy.sources}

    class Handler(GuardedHandler):
        HEADER = HEADER
        MAX_BODY_BYTES = MAX_BODY_BYTES

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/health":
                self._send(404, {"ok": False})
            elif self._allowed():
                current = code_version()
                judge = scanner.judge
                self._send(
                    200,
                    {
                        "ok": True,
                        "db_version": scanner.db.version,
                        "judge": judge.name if judge else None,
                        "code_version": started_version,
                        "stale": current != started_version,
                        # What the mod should do when it cannot reach this server at all.
                        "on_error": on_error,
                    },
                )

        def do_POST(self) -> None:  # noqa: N802
            raw = self._read_body()
            if raw is None or not self._allowed():
                return
            if self.path == "/shutdown":
                self._send(200, {"ok": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if self.path not in ("/scan", "/allow"):
                self._send(404, {"ok": False})
                return
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = None
            if not isinstance(body, dict):
                self._send(400, {"ok": False, "error": "body must be a JSON object"})
                return
            if self.path == "/allow":
                sha, session = body.get("sha256"), body.get("session")
                if not (isinstance(sha, str) and len(sha) == 64):
                    self._send(400, {"ok": False, "error": "sha256 required"})
                    return
                done = scanner.allow(sha, session if isinstance(session, str) else None)
                scanner.log.write_override(sha, session if isinstance(session, str) else None, done)
                self._send(200, {"ok": done})
                return
            try:
                self._send(200, handle_scan(scanner, body, root))
            except Exception as err:  # noqa: BLE001 - always answer; the mod decides by source
                self._send(200, {"ok": False, "error": f"internal {type(err).__name__}"})

    return Handler


def build_scanner(var_dir: Path | str, policy: Policy | None = None) -> Scanner:
    var_dir = Path(var_dir)
    if policy is None:
        user_file = default_policy_path(var_dir)
        # An existing but broken file raises PolicyError: the server must not start with weaker rules.
        policy = load_policy(user_file if user_file.exists() else None)
    if os.environ.get("JEV_SCAN_LAYER3", "").lower() == "off":
        policy = policy.with_layer3_off()
    try:
        # The adapter's own limit stays below the scanner's deadline, with no retry.
        judge = default_judge(var_dir=var_dir, tag="scan", timeout=min(4.0, policy.judge_deadline_s), max_retries=0)
    except JudgeConfigError:
        judge = None  # no key: layer 3 reports "unavailable" and policy decides
    return Scanner(policy, judge, log=ScanLog(var_dir / "scan-log.jsonl"))


def serve(port: int = DEFAULT_PORT, var_dir: str | Path | None = None) -> None:
    var = Path(var_dir).resolve() if var_dir else var_path()
    var.mkdir(parents=True, exist_ok=True)
    scanner = build_scanner(var)
    # Paths on the allowlist (this project's own docs) are matched relative to this folder: JEV_SCAN_ROOT, else the working directory.
    root = os.environ.get("JEV_SCAN_ROOT") or str(Path.cwd())
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(scanner, root))
    print(
        f"jev_scan listening on 127.0.0.1:{port} (db {scanner.db.version}, judge={scanner.judge.name if scanner.judge else 'none'}, "
        f"code {code_version()})",
        flush=True,
    )
    server.serve_forever()
