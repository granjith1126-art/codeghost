#!/usr/bin/env python3
"""Seed faults into a Python project and ask: does the selected subset of tests still catch them?

    python scripts/mutation_test_selection.py <clone> --python <venv python> --mutants 40 --out results.json

It EXECUTES the project's tests (full suite once per mutant, then each selected subset), so run it only on code you trust, ideally in a
throw-away checkout. The checkout is restored after every mutant.

For each mutant (a small change such as `==` -> `!=`, `and` -> `or`, `True` -> `False`, `+` -> `-`, `return x` -> `return None`):
  * run the full suite: the mutant is KILLED when at least one test fails (survivors are equivalent or untested and are left out);
  * ask select_tests() for the tests of the mutated file, given the enclosing function as the changed symbol (what `codeghost tests` gets
    from `git diff`), in four lists: full candidate list, focused, top 25, top 10;
  * run each list and record whether it catches the mutant and how long it takes.
Mutants are chosen with a fixed seed, so a rerun picks the same ones.
"""
from __future__ import annotations

import argparse
import ast
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codeghost_core.analysis.codegraph import build_graph          # noqa: E402
from codeghost_core.testing.select import select_tests, is_test_file   # noqa: E402

CMP_SWAP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt,
            ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
BIN_SWAP = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Add}


class Site:
    def __init__(self, kind, node, enclosing):
        self.kind, self.node, self.enclosing = kind, node, enclosing


def sites(tree):
    out = []

    def walk(node, enclosing):
        name = enclosing
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = node.name
        if enclosing:                                                   # only inside a def/class: module constants are not "code"
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in CMP_SWAP:
                out.append(Site("compare", node, enclosing))
            elif isinstance(node, ast.BoolOp):
                out.append(Site("boolop", node, enclosing))
            elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
                out.append(Site("bool", node, enclosing))
            elif isinstance(node, ast.BinOp) and type(node.op) in BIN_SWAP:
                out.append(Site("binop", node, enclosing))
            elif isinstance(node, ast.Return) and node.value is not None and not (isinstance(node.value, ast.Constant) and node.value.value is None):
                out.append(Site("return", node, enclosing))
        for child in ast.iter_child_nodes(node):
            walk(child, name)
    walk(tree, "")
    return out


def mutate(tree, site):
    n = site.node
    if site.kind == "compare":
        n.ops[0] = CMP_SWAP[type(n.ops[0])]()
    elif site.kind == "boolop":
        n.op = ast.Or() if isinstance(n.op, ast.And) else ast.And()
    elif site.kind == "bool":
        n.value = not n.value
    elif site.kind == "binop":
        n.op = BIN_SWAP[type(n.op)]()
    elif site.kind == "return":
        n.value = ast.Constant(value=None)
    ast.fix_missing_locations(tree)


def run_tests(py, repo, paths, timeout):
    cmd = [py, "-m", "pytest", "-q", "--tb=no", "-p", "no:cacheprovider", "-rf"] + (paths or [])
    t0 = time.time()
    try:
        r = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "seconds": round(time.time() - t0, 2), "failed": []}
    failed = sorted({re.sub(r"::.*", "", ln.split(" ", 1)[1]) for ln in r.stdout.splitlines() if ln.startswith("FAILED ")} |
                    {re.sub(r"::.*", "", ln.split(" ", 1)[1]) for ln in r.stdout.splitlines() if ln.startswith("ERROR ")})
    status = "fail" if (r.returncode not in (0, 5) or failed) else "pass"
    return {"status": status, "seconds": round(time.time() - t0, 2), "failed": failed, "rc": r.returncode}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--python", required=True)
    ap.add_argument("--src", default="src")
    ap.add_argument("--mutants", type=int, default=40)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--out", default="mutation-results.json")
    ap.add_argument("--start", type=int, default=0, help="resume: first candidate index")
    ap.add_argument("--stop-after", type=int, default=0, help="stop after N more mutants (for time-boxed calls)")
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    out = Path(a.out)
    done = json.loads(out.read_text()) if out.exists() else {"mutants": [], "baseline": None}
    if done["baseline"] is None:
        done["baseline"] = run_tests(a.python, repo, [], a.timeout * 2)
        if done["baseline"]["status"] != "pass":
            print("the unmodified suite does not pass; refusing to continue:", done["baseline"], file=sys.stderr)
            out.write_text(json.dumps(done, indent=1))
            return 1
    graph = build_graph(repo)
    files = sorted(p.relative_to(repo).as_posix() for p in (repo / a.src).rglob("*.py"))
    rng = random.Random(a.seed)
    cands = []
    for rel in files:
        text = (repo / rel).read_text(encoding="utf-8")
        for i, s in enumerate(sites(ast.parse(text))):
            cands.append((rel, i, s.kind, s.enclosing))
    rng.shuffle(cands)
    cands = cands[:a.mutants]
    ran = 0
    for idx, (rel, site_i, kind, enclosing) in enumerate(cands):
        if idx < len(done["mutants"]):
            continue
        original = (repo / rel).read_text(encoding="utf-8")
        tree = ast.parse(original)
        site = sites(tree)[site_i]
        mutate(tree, site)
        row = {"file": rel, "kind": kind, "symbol": enclosing, "line": site.node.lineno}
        try:
            (repo / rel).write_text(ast.unparse(tree) + "\n", encoding="utf-8")
            full = run_tests(a.python, repo, [], a.timeout)
            row["full"] = full
            if full["status"] == "fail":
                for label, kw in (("candidates", {}), ("focused", {"focus": True}), ("top25", {"top": 25}), ("top10", {"top": 10})):
                    sel = select_tests(repo, [rel], graph, symbols={rel: {enclosing}}, **kw)
                    paths = sel.paths()
                    row[label] = {"n": len(paths), **(run_tests(a.python, repo, paths, a.timeout) if paths else {"status": "none", "seconds": 0, "failed": []})}
        finally:
            (repo / rel).write_text(original, encoding="utf-8")
        done["mutants"].append(row)
        out.write_text(json.dumps(done, indent=1))
        ran += 1
        print(f"[{idx + 1}/{len(cands)}] {rel}:{row['line']} {kind} -> {full['status']}", file=sys.stderr, flush=True)
        if a.stop_after and ran >= a.stop_after:
            print("paused: run the same command again to continue", file=sys.stderr)
            return 75
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
