# Jev-toolkit-Scanner v0.1.0 (EXPERIMENTAL)

First public cut of `jev_scan`, a prompt-injection scanner for Claude Code, and its `jev-scan` hook mod. **A learning project, not a security product.**

## What it is

Scans text before the model reads it (web pages, MCP results, files, shell output, typed prompts) with three layers: deterministic rules, a sourced threat database, and an optional judgement model (TypeSafe Jev, replaceable behind the `Judge` interface in Jev-toolkit-usage). Result: allow, flag, strip (undoable) or block, with reasons.

## Honest numbers (offline layers, no key)

| | Detected, excl. hard | Detected, incl. hard |
|---|---|---|
| Sets the rules were tuned on (263 attacks) | 93% | 85% |
| Fresh set `heldout7`, first run | 74% (28/38) | 64% |
| Fresh set `heldout8`, first run | 75% (15/20) | 62% |
| Earlier fresh set `heldout6` | 48% (12/25) | 40% |
| Newest fresh set `heldout9` (shapes from public benchmarks), first run | **24% (6/25)** | 20% |

`heldout9` is now 25/25 after fixes written for it: a tuned number, not a measurement. Benign text: about 13% gets a warning and about 3% is blocked or stripped on the tuned sets (17% warned on the newest fresh benign set). With a key and `layer3 = "always"` detection reaches the 90s on one fresh set at about 25% false alarms and sends text to a US service; that is off by default.

## Known limits

Paraphrase, most languages (the classic override sentence in 10 languages, a few more shapes in Polish and Turkish), images and other non-text, split attacks (beyond quoted fragments and hyphenated line ends), instructions in code comments and CSV cells, WebFetch summaries. The full list is in the doc. Without a key, borderline untrusted text is blocked (fail closed); `judge_down = "flag"` or `layer3 = "off"` trades that for more misses.

## Verified

207 Python tests offline (JEV_JUDGE=fake) on Windows; a CI workflow for Windows and Linux exists but has not run yet (nothing is on GitHub); the hook in a real headless Claude Code session (warn and block re-checked on 2026-11-04); `claude plugin validate` and `claude plugin test` (18 tests). Not verified: desktop UI toasts, WebFetch and MCP tools, long sessions.

## Install

See the README: install `Jev-toolkit-usage`, then this package, then `python -m jev_scan scan --source web page.html`.
