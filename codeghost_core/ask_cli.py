"""Terminal questions for ``codeghost fix --ask``: show each proposed fix and apply it only when the person says yes."""
from __future__ import annotations

import re
import sys
from typing import Callable, Optional, Tuple

from codeghost_core.healing.findings_fix import Proposal

ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def make_asker(read: Callable[[str], str] = input,
               write: Optional[Callable[[str], None]] = None) -> Callable[[Proposal], Tuple[str, Optional[str]]]:
    out = write or (lambda text: print(text, file=sys.stderr, flush=True))
    state = {"all": False}

    def ask(p: Proposal) -> Tuple[str, Optional[str]]:
        out(f"\n[{p.rule_id}] {p.file_path}:{p.line}\n  {p.message}")
        if p.snippet:
            out(f"  > {p.snippet}")
        if not p.has_edit:
            out(f"  No safe automatic edit. What to do: {p.guidance}")
            return "skip", None
        out("".join("    " + ln if ln.endswith("\n") else "    " + ln + "\n" for ln in p.diff.splitlines(keepends=True)).rstrip())
        out(f"  Proposed by {p.source}, confidence {p.confidence:.0%}. {p.explanation}")
        if state["all"]:
            return "yes", None
        options = "[y]es apply, [n]o skip, [a]ll remaining, [q]uit" + (", [e] choose the variable name" if p.asks_name else "")
        while True:
            try:
                answer = read(f"  Apply this fix? {options}: ").strip().lower()
            except EOFError:
                return "quit", None
            if answer in ("y", "yes"):
                return "yes", None
            if answer in ("n", "no", ""):
                return "no", None
            if answer in ("a", "all"):
                state["all"] = True
                return "yes", None
            if answer in ("q", "quit"):
                return "quit", None
            if answer in ("e", "env") and p.asks_name:
                try:
                    name = read("  Environment variable name: ").strip()
                except EOFError:
                    return "quit", None
                if ENV_NAME.match(name):
                    return "env", name
                out("  Use letters, digits and underscores, starting with a letter or underscore.")
                continue
            out("  Please answer y, n, a or q.")

    return ask
