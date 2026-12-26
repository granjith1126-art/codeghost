"""Turns a request into a list of steps, with fixed rules. No language model takes part.

The plan depends on the caller's words and options only. Nothing read from a repository reaches this module, and a plan
never carries a permission: a protected step says what it ``needs``, and the caller has to have granted it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

# action -> steps. A step with a condition is planned only when the caller asked for that option.
PIPELINE = [
    ("get", None), ("scan", None), ("record_baseline", "update_baseline"), ("repair_tests", "run_tests"), ("fix", None),
    ("test_fixes", "verify_tests"), ("ask_person", "ask"), ("check", None), ("deliver", None), ("write_folder", "in_place"),
    ("report", None), ("publish", "pr"),
]
CHANGES_CODE = {"repair_tests", "fix", "test_fixes", "ask_person", "check", "deliver", "write_folder", "publish"}
WEBSITE = {"website-scan": ["get", "risk", "scan", "show"], "website-fix": ["repair_tests", "fix", "check", "keep"]}
# These already are one step each: the command does the work, the brain checks what it may do.
SINGLE = ("graph", "intel", "tests", "prepare", "replay", "monitor", "review", "legacy-heal", "legacy-explain", "legacy-fix", "legacy-pr", "legacy-scan")


def plan(action: str, options: Optional[Dict] = None) -> List[str]:
    options = options or {}
    if action in SINGLE:
        return [action]
    if action in WEBSITE:
        return [s for s in WEBSITE[action] if s != "repair_tests" or options.get("run_tests")]
    if action not in ("scan", "fix", "investigate"):
        raise ValueError(f"no plan for '{action}'")
    # Writing a baseline records findings; it does not change code.
    read_only = action == "scan" or options.get("update_baseline")
    steps = [name for name, option in PIPELINE if (option is None or options.get(option)) and not (read_only and name in CHANGES_CODE)]
    return steps + (["investigate"] if action == "investigate" else [])


# ------------------------------------------------------------------------------------------------ simple sentences
@dataclass
class Understood:
    action: str = ""
    target: str = ""
    options: Dict = field(default_factory=dict)
    question: str = ""                       # set when the request is not clear: ask this instead of guessing
    notes: List[str] = field(default_factory=list)


_ACTIONS = {
    "scan": r"scan|check|inspect|audit|analy[sz]e|find|list|show|detect|look for|search for",
    "fix": r"fix|repair|heal|correct|solve|resolve|patch",
    "investigate": r"investigate|explain|give evidence for",
    "intel": r"describe|profile",
}
_OPTIONS = {
    "verify_tests": r"(?:and )?(?:run|execute|check (?:it|them|the fix(?:es)?) with|test (?:it|them) with) (?:the |its |all |my )?(?:project'?s )?(?:unit )?tests?",
    "pr": r"(?:and )?(?:open|create|make|send|raise) (?:a |the )?(?:pull request|pr)\b(?: with (?:the |your )?(?:fixes|changes|result))?",
    "in_place": r"(?:and )?(?:(?:write|save|put) (?:the |your )?(?:fixes|changes) (?:in|into|to) (?:my|the) (?:own )?folder|in place)",
}
_HERE = r"(?:this|the current|current|my) (?:repo(?:sitory)?|folder|directory|project|code(?: ?base)?)|here"
_FILLER = (r"please|can|could|would|will|you|i|want|need|to|me|for|the|a|an|any|all|every|its|it|them|my|your|and|then|also|in|on|of|at|with|"
           r"from|there|what|which|are|is|just|only|everything|whole|automatically|codeghost|"
           r"repo|repository|project|code|codebase|file|files|folder|"
           r"problems?|issues?|bugs?|errors?|warnings?|findings?|vulnerabilit(?:y|ies)|mistakes?|weakness(?:es)?|defects?|security|safety|risky?")
_NOT = r"\b(?:do not|don'?t|dont|never|without|no|not)\b"
CAN_DO = ("I can scan a repository, fix what the scan finds, investigate the findings, or describe the repository. "
          'For example: "scan this repo" or "fix the problems in https://github.com/owner/repo".')


def understand(sentence: str, target: Optional[str] = None) -> Understood:
    """Match a simple sentence. Every word has to be understood; otherwise the answer is a question, not a guess."""
    text = " ".join(sentence.strip().split())
    out = Understood(target=target or "")
    rest = " " + text + " "
    found = re.findall(r"(?:https?://|git@|ssh://)[^\s,;\"']+", rest)
    for link in found:
        rest = rest.replace(link, " ")
    links = [f.rstrip(".?!)") for f in found]
    for m in re.findall(r"\b(?:in|on|of|repo|repository|project|scan|fix|check)\s+([A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]*[A-Za-z0-9_])(?=[\s,;?!.]|$)", rest):
        links.append(m)
        rest = rest.replace(m, " ")
    rest = rest.lower()
    if re.search(rf"\b(?:{_HERE})\b", rest):
        rest = re.sub(rf"\b(?:{_HERE})\b", " ", rest)
        if not links and not target:
            links.append(".")
    if target is None:
        if len(set(links)) > 1:
            out.question = f"Which one do you mean: {' or '.join(dict.fromkeys(links))}? I work on one repository at a time."
            return out
        out.target = links[0] if links else ""
    elif links and set(links) != {target}:
        out.question = f"Which one do you mean: {target} or {' or '.join(dict.fromkeys(links))}?"
        return out

    if re.search(_NOT, rest):
        out.question = 'I do not follow sentences that say what not to do. Say only what you want, for example "scan this repo".'
        return out
    for option, pattern in _OPTIONS.items():
        rest, n = re.subn(rf"\b{pattern}\b", " ", rest)
        if n:
            out.options[option] = True
    wanted = []
    for action, pattern in _ACTIONS.items():
        rest, n = re.subn(rf"\b(?:{pattern})\b", " ", rest)
        if n:
            wanted.append(action)
    if "fix" in wanted and "scan" in wanted:
        wanted.remove("scan")                                     # fixing starts with a scan
    unknown = [w for w in re.findall(r"[^\s,;.?!\"()]+", re.sub(rf"\b(?:{_FILLER})\b", " ", rest)) if re.search(r"\w", w)]
    if unknown:
        out.question = f"I do not understand \"{' '.join(unknown[:6])}\". {CAN_DO}"
    elif not wanted:
        out.question = f"What should I do? {CAN_DO}"
    elif len(wanted) > 1:
        out.question = f"Which one first: {' or '.join(wanted)}? I do one of them at a time."
    elif out.options and wanted[0] != "fix":
        out.question = f"That belongs to fixing, and you asked me to {wanted[0]}. Do you want me to fix the repository?"
    elif not out.target:
        out.question = "Which repository? Give a GitHub link, owner/repo, or a folder."
    if out.question:
        return out
    out.action = wanted[0]
    if out.action == "fix" and re.search(r"\b(?:security|vulnerabilit|safety)", text.lower()):
        out.notes.append("This fixes every kind of problem the scan finds, not only security problems.")
    if Path(out.target).is_dir():
        out.target = str(Path(out.target).resolve())
    return out
