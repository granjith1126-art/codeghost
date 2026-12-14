---
name: codeghost
description: Scan a GitHub repo or folder for bugs, security issues, risky config and vulnerable dependencies, fix them with a local model (no external API), and return the corrected repo. Use when the user gives a repo link and asks to scan, check, fix or heal it.
---

# CodeGhost

Run from the CodeGhost checkout (this repository). Headless: never start the website unless asked.

1. `python codeghost.py doctor` (if something is `[!!]`: `python codeghost.py setup`).
2. `python codeghost.py fix <repo link | owner/repo | folder> --out codeghost-out --json`
3. Read `codeghost-out/summary.json`. Hand the user `codeghost-out/corrected-repo/` (or the zip), or apply
   `codeghost-out/codeghost-fixes.patch` with `git apply`. Summarise what was fixed, and list `manual_review` and `unfixed` findings.

Rules: do not commit, push or open a pull request unless asked (`--pr` does that, needs `GITHUB_TOKEN`). `--run-tests` executes the
repository's code, so ask first. Private repos need `GITHUB_TOKEN`. Always show the diff; fixes can be wrong. Full details: AGENTS.md.
