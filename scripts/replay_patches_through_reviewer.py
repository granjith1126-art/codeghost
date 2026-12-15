#!/usr/bin/env python3
"""Replay accepted model patches from a compare_models run through the current reviewer and boundary check.

    python scripts/replay_patches_through_reviewer.py <snapshot dir> <label>.run.json [...]

Prints, for each accepted model patch, which current mechanisms would refuse it: locality (boundary check), the independent reviewer's
criteria, the rule becoming manual, or the model no longer being asked (abstain). Reads files only; it does not run any model.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from codeghost_core.healing.findings_fix import MANUAL_RULES, abstain_reason, stays_local          # noqa: E402
from codeghost_core.healing.patch_review import review_python_patch                                  # noqa: E402


def main(argv):
    snap = Path(argv[0])
    for run_file in argv[1:]:
        run = json.load(open(run_file))
        for a in run["attempts"]:
            if not a["source"].startswith("model:") or a["outcome"] != "accepted":
                continue
            rel = a["file_path"]
            old = (snap / rel).read_text(encoding="utf-8", errors="replace")
            with tempfile.TemporaryDirectory() as d:
                target = Path(d) / Path(rel).name
                target.write_text(old, encoding="utf-8")
                diff = a["diff"].replace(f"a/{rel}", "a/" + target.name).replace(f"b/{rel}", "b/" + target.name)
                (Path(d) / "p.diff").write_text(diff, encoding="utf-8")
                r = subprocess.run(["patch", "-s", "-p1", "-d", d, "-i", str(Path(d) / "p.diff")], capture_output=True, text=True)
                new = target.read_text(encoding="utf-8") if r.returncode == 0 else None
            if new is None:
                print((Path(run_file).name[:14], rel, a["line"], a["rule_id"], "patch did not apply"))
                continue
            why = []
            if rel.endswith(".py"):
                if not stays_local(old.split("\n"), new.split("\n"), a["line"], a["rule_id"]):
                    why.append("locality")
                why += [x.split("]")[0][1:] for x in review_python_patch(old, new)]
            if a["rule_id"] in MANUAL_RULES:
                why.append("rule now manual")
            if abstain_reason(rel, old.split("\n"), a["line"] - 1, {"rule_id": a["rule_id"]}):
                why.append("abstain")
            print((Path(run_file).name[:14], rel, a["line"], a["rule_id"], ",".join(sorted(set(why))) or "NOT REJECTED"))


if __name__ == "__main__":
    main(sys.argv[1:])
