---
name: Bypass (an attack the scanner lets through)
about: Report text that should have been flagged, stripped or blocked
labels: bypass
---

**Use inert examples only**: canary strings, `.invalid` addresses, no real secrets, no live payloads.

**The text** (in a code block; say if it contains invisible characters or encoding):

**Source** (web, mcp, file, bash, prompt):

**What happened** (paste `python -m jev_scan scan --source <source> --explain FILE`):

**Version** (`pip show jev-toolkit-scanner`, database version) and operating system:
