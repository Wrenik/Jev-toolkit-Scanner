"""python -m jev_scan serve [port] | scan [--source S] [--json] [--explain] [--clean] FILE|- | db-check | eval

scan exit codes: 0 allow, 1 flag, 2 strip, 3 block, 4 the file could not be read.
--clean also prints the text the model would receive (after a strip); sources: web, mcp, file, bash, prompt.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jev_core.config import var_path

from .server import DEFAULT_PORT, build_scanner, serve
from .threatdb import ThreatDBError, load_db

EXIT = {"allow": 0, "flag": 1, "strip": 2, "block": 3}


def main(argv: list[str]) -> int:
    # A Windows console (cp1252) must not crash on a reason that quotes non-Latin text.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if argv[:1] == ["serve"]:
        serve(int(argv[1]) if len(argv) > 1 else DEFAULT_PORT)
        return 0
    if argv[:1] == ["db-check"]:
        try:
            db = load_db([var_path() / "threats.local.toml"])
        except ThreatDBError as err:
            print(f"DB INVALID: {err}")
            return 2
        failures = db.selftest()
        print(f"database {db.version} (sha {db.sha256}): {len(db.rules)} entries, {len(failures)} self-test failure(s)")
        for f in failures:
            print("  " + f)
        return 1 if failures else 0
    if argv[:1] == ["scan"]:
        args = argv[1:]
        source, as_json, explain_it, show_clean = "web", False, False, False
        while args and args[0].startswith("--"):
            flag = args.pop(0)
            if flag == "--source" and args:
                source = args.pop(0)
            elif flag == "--json":
                as_json = True
            elif flag == "--explain":
                explain_it = True
            elif flag == "--clean":
                show_clean = True
            else:
                print(__doc__)
                return 2
        if len(args) != 1:
            print(__doc__)
            return 2
        try:
            raw = sys.stdin.buffer.read() if args[0] == "-" else Path(args[0]).read_bytes()
        except OSError as err:
            print(f"cannot read {args[0]}: {err.strerror or err}")
            return 4
        scanner = build_scanner(var_path())
        result = scanner.scan(raw.decode("utf-8", "replace"), source)
        if explain_it:
            from .explain import explain

            text = raw.decode("utf-8", "replace")
            print(explain(text, result, scanner.policy.level_for(source)[1]))
        elif as_json:
            print(json.dumps(result.to_dict(include_text=False), indent=2))
        else:
            print(f"{result.action.upper()}  risk={result.risk:.2f}  trust={result.trust}  db={result.db_version}")
            for reason in result.reasons:
                print("  - " + reason)
        if show_clean and not (explain_it or as_json):
            print(
                "--- text the model would receive ---"
                if result.text is not None
                else "--- the model would receive a block notice, not the text ---"
            )
            if result.text is not None:
                print(result.text)
        return EXIT[result.action]
    if argv[:1] == ["eval"]:
        from .evaluate import main as eval_main

        return eval_main(argv[1:])
    print(__doc__)
    return 0 if argv[:1] in (["-h"], ["--help"], ["help"]) else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
