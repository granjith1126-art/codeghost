"""Run self-healing against every bug in amigoscode/java-bug-hunt and report the fix rate.

Usage:
    python scripts/run_java_bug_hunt.py /path/to/java-bug-hunt [--max-attempts N] [--limit N]

Requires:
    - Maven able to reach Maven Central (download dependencies on first run).
    - A JDK (21, matching the project's pom.xml) on PATH.
    - The built-in local model downloaded (see scripts/download_model.py), or
      results will only reflect what an empty rule layer can do for Java,
      which today is nothing (see codeghost_core/healing/rules.py) -- every bug will
      show as "not_healed" with a clear "no model" note instead of silently
      looking like a 0% fix rate from a working pipeline.

The repo has one JUnit test class per bug, organised as
src/main/java/.../<tier>/bugNN/*.java with a matching src/test/.../bugNN
directory. This script runs the healing loop scoped to one bug's test class
at a time (via `-Dtest=...`), so a slow/stuck bug can't block the rest, and
each bug gets a fresh in-place copy reverted afterwards (HealingLoop.heal
already works on a temp copy; we just make sure we don't commit any change
back here -- this is a benchmark, not a repair run someone should keep).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from codeghost_core.healing.local_model import load_default_model
from codeghost_core.healing.loop import HealingLoop

BUG_DIR_RE = re.compile(r"bug(\d+)$")


def find_bugs(repo: Path):
    """(tier, bug_number, test_class_fqcn) for every bug in the repo."""
    bugs = []
    for test_dir in sorted((repo / "src" / "test" / "java").rglob("bug*")):
        if not test_dir.is_dir():
            continue
        m = BUG_DIR_RE.search(test_dir.name)
        if not m:
            continue
        tier = test_dir.parent.name  # easy / medium / hard
        for test_file in test_dir.glob("*Test.java"):
            package = ".".join(test_file.relative_to(repo / "src" / "test" / "java").parts[:-1])
            fqcn = f"{package}.{test_file.stem}"
            bugs.append((tier, int(m.group(1)), fqcn))
    return bugs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("repo", type=Path)
    parser.add_argument("--max-attempts", type=int, default=6)
    parser.add_argument("--limit", type=int, default=None, help="only run the first N bugs (smoke test)")
    parser.add_argument("--out", type=Path, default=Path("reports/java_bug_hunt/results.json"))
    parser.add_argument("--only", default="", help="comma-separated labels such as easy/bug01,medium/bug84 (diagnosis)")
    parser.add_argument("--verbose", action="store_true", help="print every attempt's outcome and diff")
    parser.add_argument("--resume", action="store_true",
                        help="skip bugs already recorded in <out>.partial.json (written after every bug)")
    args = parser.parse_args()

    repo = args.repo.resolve()
    bugs = find_bugs(repo)
    if args.only:
        wanted = {w.strip() for w in args.only.split(",") if w.strip()}
        bugs = [b for b in bugs if f"{b[0]}/bug{b[1]:02d}" in wanted]
    if args.limit:
        bugs = bugs[: args.limit]
    print(f"Found {len(bugs)} bugs across {len({b[0] for b in bugs})} tiers")

    try:
        model = load_default_model()
        model_name = model.name
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"WARNING: no local model available ({exc}). Every bug will be reported as "
              f"'not_healed (no model)' -- this is not a real 0% fix rate, see the script's docstring.")
        model, model_name = None, None

    results = []
    by_tier = defaultdict(lambda: {"healed": 0, "partially_healed": 0, "not_healed": 0, "error": 0, "total": 0})
    t0 = time.time()
    partial = args.out.with_name(args.out.name + ".partial.json")
    done = set()
    if args.resume and partial.exists():
        for r in json.loads(partial.read_text()):
            results.append(r)
            done.add(r["test_class"])
            by_tier[r["tier"]]["total"] += 1
            by_tier[r["tier"]][r["status"] if r["status"] in by_tier[r["tier"]] else "not_healed"] += 1
        print(f"Resuming: {len(done)} bugs already done")

    def save_partial():
        args.out.parent.mkdir(parents=True, exist_ok=True)
        partial.write_text(json.dumps(results, indent=1))

    for i, (tier, number, fqcn) in enumerate(bugs, 1):
        if fqcn in done:
            continue
        label = f"{tier}/bug{number:02d}"
        print(f"[{i}/{len(bugs)}] {label} ({fqcn}) ...", end=" ", flush=True)
        try:
            loop = HealingLoop(model, max_attempts=args.max_attempts, language="java",
                               test_args=[f"-Dtest={fqcn}"])
            result = loop.heal(repo, in_place=False)
            status = result.status if model is not None else "not_healed (no model)"
            print(f"{status} ({len(result.attempts)} attempts)")
            if args.verbose:
                for a in result.attempts:
                    print(f"    attempt {a.number}: {a.source} -> {a.outcome} ({a.file_path} {a.function})")
                    for ln in (a.diff or "").splitlines()[:25]:
                        print("      " + ln)
            results.append({"tier": tier, "bug": number, "test_class": fqcn, "status": result.status,
                            "attempts": len(result.attempts), "summary": result.summary()})
            by_tier[tier]["total"] += 1
            by_tier[tier][result.status if result.status in by_tier[tier] else "not_healed"] += 1
            save_partial()
        except Exception as exc:
            print(f"ERROR: {exc}")
            results.append({"tier": tier, "bug": number, "test_class": fqcn, "status": "error", "error": str(exc)})
            by_tier[tier]["total"] += 1
            by_tier[tier]["error"] += 1
            save_partial()

    elapsed = time.time() - t0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "model": model_name, "elapsed_seconds": round(elapsed, 1),
        "by_tier": by_tier, "results": results,
    }, indent=2))

    print(f"\nDone in {elapsed:.0f}s. Results written to {args.out}")
    for tier, counts in sorted(by_tier.items()):
        healed = counts["healed"]
        total = counts["total"]
        print(f"  {tier}: {healed}/{total} fully healed ({100 * healed / total:.0f}%)" if total else f"  {tier}: 0 bugs")


if __name__ == "__main__":
    main()
