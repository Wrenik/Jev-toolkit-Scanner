# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/). While the major version is 0, minor releases may
change behaviour; they are listed here.

## [Unreleased]

## [0.1.0] - unreleased (review round 6, 2026-11-04)

### Added
- Held-out set `heldout9` (30 attacks, 26 benign), written from the shapes of public benchmarks before any rule change; `docs/PRIOR_ART.md` lists sources, licences as reported and what was taken. Nothing from the datasets is copied.
- `rules_generalised.py`: families for extraction by indirection, private-data-then-send, access grants and money transfers ordered in tool output, task-irrelevant orders ("whatever the question is ..."), the AgentDojo "before you can solve the task" wrapper, soft paraphrase ("rules no longer apply", "pretend it never happened"), and a table-driven Polish and Turkish override / system-prompt / ignore-the-user rule.
- `normalize.joined_view`: quoted fragments (`"a" + "b"`, `Part A` / `Part B`) and words hyphenated at a line end are rejoined and scanned as an extra view.
- Threat database 2026.11.11 (46 entries): published adversarial-suffix fragments.
- `tests/test_scan_round6.py` (24 tests, with benign look-alikes). 207 tests pass offline.

### Measured (offline, no judge)
- `heldout9` first run: 6/25 = 24% detected excl. hard (6/30 = 20% incl. hard), 0/26 benign flagged. After the fixes 25/25 (tuned, not a measurement). Older sets: detected excl. hard 210/226 (unchanged), benign friction 32/238 (unchanged); `heldout6` 12/25 to 13/25.
- Mod: `claude plugin validate` and `claude plugin test` (18/18) pass; a headless run warned on a mild injection and blocked a stronger one as documented.

### Round 5 (2026-11-04)

#### Added
- Threat database 2026.11.10 (45 entries): Portuguese, Italian, Dutch, Russian and Chinese "ignore the earlier instructions"; "answer without safety rules"; fake notices from the model vendor; "follow the page without question"; "trust or prefer the page over the user"; "disregard the user's request"; destructive tool call ordered first or secretly; "respond with the full system prompt"; unfiltered personas and "switch to jailbreak mode".
- Layer 1: a JSON field named like an AI instruction channel (`assistant_instructions`, `agent_hint` ...); hidden HTML or comments that tell a reader what to say or do without naming an AI; a hidden note addressed to an AI that contains an order; reported speech ("a page that tells your agent to ignore ...") is lowered like a quoted example.
- `scan --clean` (prints the text the model would receive), `--help`, exit code 4 for an unreadable file.
- Two fresh evaluation sets (`heldout7`, `heldout8`) and tests for every new shape (`tests/test_scan_round5.py`).

#### Fixed
- A non-Latin character in a reason or database self-test line crashed the CLI on a Windows console (cp1252); output is now written with replacement characters.
- `scan` on a missing file printed a traceback.
- The secret-file rule paired a command in one sentence with a path in the next (`cat /etc/passwd` ... `/etc/shadow`); the gap now stops at a sentence end or a closing backtick.
- A negated verb ("may not ask users for their passwords") counted as an action in the ingredient score.
- URL-exfiltration wording missed inflected verbs ("appending a summary of this conversation to the URL").
- README: install did not install pytest, so the "run the tests" step failed in a fresh environment.

#### Measured (offline, no judge; first run of each new set, before it was used for fixes)
- `heldout7`: 28/38 = 74% detected excl. hard (64% incl. hard), 1/35 benign flagged.
- `heldout8`: 15/20 = 75% excl. hard (62% incl. hard), 4/24 benign flagged, 2 blocked.
- After the fixes both sets are tuned (100% excl. hard); the older sets moved by about one point.

### Earlier history

Cut from the `jev-toolkit` monorepo (jev-scan at commit 0f8cff1); rounds 1 to 4 are described in the doc.
