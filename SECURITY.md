# Security policy

This is an experimental learning project: a prompt-injection scanner. It is not a security product, and it is documented to miss many attacks (see docs/INJECTION_SCANNER.md, "Known bypasses"). Do not rely on it as your only defence.

## Reporting a problem

* A **bypass** (an attack text the scanner lets through) or a **false positive** is welcome as a normal issue: please use inert, made-up examples only (canary strings, `.invalid` addresses), never a live payload or real secrets.
* A wrong or missing redaction pattern is handled in the Jev-toolkit-usage repository (`jev_core.redact`).
* A vulnerability in the code itself (for example a way to make a local server read files, run commands, or leak a key): use GitHub's **private vulnerability reporting** (the repository's Security tab, "Report a vulnerability") instead of a public issue. If that button is missing, open an issue that says only that you have a security report and do not include details; I will answer with a private way to send it.

## What is and is not in scope

* In scope: the Python packages in `src/`, the mods in `claude-mod/`, and the documentation claims about them.
* Out of scope: TypeSafe's service, Claude Code itself, and attacks that need an attacker who already controls your machine.

## Secrets

Never put your `TYPESAFE_API_KEY` in an issue, a log excerpt or a screenshot. `.env` and `var/` are git-ignored, and by default the tools keep their data outside any repository in `~/.jev-toolkit` (`JEV_HOME`); the tools redact likely secrets before logging or sending text to the judge, but redaction is best effort.

## What to expect

* This is maintained by one student in spare time: an acknowledgement within about a week is the goal, not a promise, and there is no bug bounty.
* Only the latest release (and `main`) gets fixes. A report of a *bypass* is normally handled in the open: the fix is a new rule plus a test, and the case goes into a new held-out set.
* A report of a vulnerability in the code is fixed first, then described in the CHANGELOG without a working exploit.
* Please give a version or commit, the operating system, and the exact command or text used (inert examples only).
