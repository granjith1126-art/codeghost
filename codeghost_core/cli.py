"""CodeGhost command line. Headless by default: nothing starts a server or opens a browser unless you run ``serve``.

    python codeghost.py fix  <repo-link | owner/repo | folder>   scan every file, fix, write the corrected repo
    python codeghost.py scan <repo-link | owner/repo | folder>   only list the errors
    python codeghost.py serve                                    the website (only when you ask for it)
    python codeghost.py setup                                    one-time install of the local fix model
    python codeghost.py doctor                                   check that everything needed is installed

Exit codes: 0 finished (see the summary for what was fixed), 1 the run failed, 2 bad arguments,
            10 finished with `--strict` but some findings are still unfixed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
EXIT_PARTIAL = 10


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("target", help="GitHub link, 'owner/repo', or a folder on this machine")
    p.add_argument("--out", help="Where to write results (default: ./codeghost-out/<repo name>)")
    p.add_argument("--json", action="store_true", help="Print one JSON object to stdout (progress goes to stderr)")
    p.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    p.add_argument("--ref", help="Branch, tag or commit to check out")
    p.add_argument("--full-history", action="store_true", help="Clone the full history instead of only the latest commit")
    p.add_argument("--cache-dir", help="Reuse unchanged files' findings from an earlier scan stored in this folder "
                                       "(invalidated by any change to the file, the scanner, the vulnerability database "
                                       "or, for Java, any .java/.properties file)")
    p.add_argument("--quiet", action="store_true", help="No progress messages")
    p.add_argument("--baseline", help="JSON file of known findings to hide (default: .codeghost-baseline.json in the repo)")
    p.add_argument("--update-baseline", action="store_true", help="record every current finding as known, so later runs show only new ones")
    p.add_argument("--history", action="store_true", help="also search the whole git history for secrets that were committed and later removed (clones the full history)")
    p.add_argument("--sbom", action="store_true", help="also write sbom.cdx.json (CycloneDX bill of materials with known vulnerabilities)")
    p.add_argument("--min-severity", choices=["info", "warning", "error"], help="hide findings below this level")


def _cmd() -> str:
    return "python codeghost.py" if (ROOT / "codeghost.py").is_file() else "codeghost"


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("codeghost")
    except Exception:
        return "dev"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="codeghost", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"codeghost {_version()}")
    sub = ap.add_subparsers(dest="command", required=True)

    fix = sub.add_parser("fix", help="scan and fix a repository, write the corrected repo")
    _common(fix)
    fix.add_argument("--in-place", action="store_true", help="folders only: also write the fixes into the folder itself")
    fix.add_argument("--no-model", action="store_true", help="built-in rules only, do not load the local model")
    fix.add_argument("--run-tests", action="store_true",
                     help="also repair failing Python/Java tests. This RUNS the repository's own code")
    fix.add_argument("--allow-major-upgrades", action="store_true",
                     help="bump vulnerable dependencies to the fixed version even across a major version (may break your app; run your tests)")
    fix.add_argument("--model-path", help="use another .gguf model file (for example the 3B or 7B one) instead of the default")
    fix.add_argument("--candidates", type=int, default=3,
                     help="model answers to compare per finding; only answers that pass every check count, the most agreed one wins (default 3, 1 = fastest)")
    fix.add_argument("--verify-tests", action="store_true",
                     help="run the project's own tests before and after, and undo fixes that break a passing test. RUNS the repository's code")
    fix.add_argument("--sandbox", choices=["none", "docker"],
                     help="with --verify-tests or --run-tests: where the tests run. docker (the default): a closed container without network or "
                          "access to your files. none: on this computer, only for code you trust")
    fix.add_argument("--install-deps", action="store_true", help="with --sandbox none: install the project's dependencies first (pip/npm). A container always prepares them")
    fix.add_argument("--ask", action="store_true",
                     help="after the automatic pass, show a proposed fix for every finding that needs a decision and apply it only if you say yes")
    fix.add_argument("--ask-all", action="store_true",
                     help="like --ask, but skip the automatic pass: EVERY proposed fix, including the ones the rules consider safe, waits for your yes")
    fix.add_argument("--no-folder", action="store_true", help="write the zip and patch but not the corrected-repo folder")
    fix.add_argument("--strict", action="store_true", help=f"exit with {EXIT_PARTIAL} if any finding is left unfixed")
    fix.add_argument("--pr", action="store_true", help="open a GitHub pull request with the fixes (needs a token)")
    fix.add_argument("--pr-branch", default="codeghost/fixes", help="branch name for --pr")

    scan = sub.add_parser("scan", help="only list errors and warnings, change nothing")
    _common(scan)
    scan.add_argument("--no-model", action="store_true", help=argparse.SUPPRESS)      # scanning never loads the model; accepted so one command line works for both
    scan.add_argument("--strict", action="store_true", help=f"exit with {EXIT_PARTIAL} if any error-level finding exists")

    rev = sub.add_parser("review", help="pull-request review: report only what lines changed since --base introduced (optionally post it to the PR)")
    rev.add_argument("target", nargs="?", default=".", help="the git checkout (default: current folder)")
    rev.add_argument("--base", required=True, help="branch or commit the change is compared with, e.g. origin/main")
    rev.add_argument("--out", help="where to write review.md, review.json and report.sarif")
    rev.add_argument("--min-severity", choices=["info", "warning", "error"], help="hide findings below this level")
    rev.add_argument("--no-fixes", action="store_true", help="do not compute suggested fixes")
    rev.add_argument("--max-comments", type=int, default=50, help="most inline comments to post (default 50)")
    rev.add_argument("--post", action="store_true", help="post the review to the pull request (needs --pr-number and a token)")
    rev.add_argument("--pr-number", type=int, help="pull request number (default: $CODEGHOST_PR_NUMBER)")
    rev.add_argument("--repo", help="owner/name on GitHub (default: $GITHUB_REPOSITORY or the origin remote)")
    rev.add_argument("--head-sha", help="commit the comments belong to (default: the PR head, $CODEGHOST_HEAD_SHA)")
    rev.add_argument("--token", help="GitHub token (or set GITHUB_TOKEN); never printed")
    rev.add_argument("--strict", action="store_true", help=f"exit with {EXIT_PARTIAL} if an error-level finding sits on a changed line")
    rev.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    rev.add_argument("--quiet", action="store_true")

    ag = sub.add_parser("investigate", help="Predict -> Investigate -> Repair -> Review -> Verify: case files with evidence, a reviewed patch, nothing applied or pushed")
    ag.add_argument("target", help="GitHub link, owner/repo or folder")
    ag.add_argument("--out", default="codeghost-agents", help="output folder (default codeghost-agents)")
    ag.add_argument("--max-cases", type=int, default=30, help="how many top-ranked findings get a full case file (default 30)")
    ag.add_argument("--no-model", action="store_true", help="rules only, do not load the local model")
    ag.add_argument("--model-path", help="use this .gguf model file")
    ag.add_argument("--candidates", type=int, default=3)
    ag.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    ag.add_argument("--ref", help="branch, tag or commit")
    ag.add_argument("--json", action="store_true", help="print the case summary as JSON to stdout")
    ag.add_argument("--quiet", action="store_true")

    allow = {"nargs": "+", "choices": ["run-code", "write-folder", "publish"], "default": [], "metavar": "WHAT",
             "help": "allow this request to run the repository's own code (run-code), write into your folder (write-folder) or push to GitHub (publish)"}
    do = sub.add_parser("do", help='a request in a simple sentence, for example: do "scan this repo". Fixed rules, no language model; asks when unclear')
    do.add_argument("sentence", help='what you want, in quotes: "fix the problems in owner/repo"')
    do.add_argument("target", nargs="?", help="GitHub link, owner/repo or folder, when the sentence does not name it")
    do.add_argument("--allow", **allow)
    do.add_argument("--plan", action="store_true", help="only show the steps, do nothing")
    do.add_argument("--no-model", action="store_true", help="built-in rules only, do not load the local model")
    do.add_argument("--out", help="output folder")
    do.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    do.add_argument("--quiet", action="store_true")

    rs = sub.add_parser("resume", help="continue a scan, fix or investigation that was stopped, from its last finished step")
    rs.add_argument("out", help="its output folder")
    rs.add_argument("--allow", **allow)
    rs.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    rs.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    rs.add_argument("--quiet", action="store_true")

    ts = sub.add_parser("tests", help="which tests a change can affect, tests that look flaky, files nobody tests (reads files; --rerun runs the repo's tests)")
    ts.add_argument("target", help="GitHub link, owner/repo or folder")
    ts.add_argument("--base", help="branch or commit to compare with (e.g. origin/main): select tests for the files changed since then")
    ts.add_argument("--files", nargs="+", metavar="FILE", help="select tests for these changed files instead of using git")
    ts.add_argument("--focus", action="store_true", help="list only the strongest candidates per changed file (a test that mentions the changed function, else direct importers, else the nearest); the full list stays in --json")
    ts.add_argument("--top", type=int, metavar="N", help="a budget: list only the N best-ranked tests (changed tests, then focused ones, then by evidence strength and import distance)")
    ts.add_argument("--untested", action="store_true", help="list source files no test reaches, ranked by how many files depend on them")
    ts.add_argument("--flaky", action="store_true", help="static check of test files for patterns that make tests flaky (sleep, clock, randomness, network, ...)")
    ts.add_argument("--rerun", type=int, metavar="N", help="RUNS THE REPOSITORY'S TESTS N times (selected tests, or all if none selected) and reports tests whose result changed")
    ts.add_argument("--sandbox", choices=["none", "docker"], help="with --rerun: docker (the default) = a closed container, none = on this computer")
    ts.add_argument("--install-deps", action="store_true", help="with --rerun --sandbox none: install the project's dependencies first")
    ts.add_argument("--timeout", type=int, default=600, help="with --rerun: seconds allowed per run (default 600)")
    ts.add_argument("--out", help="write the result as JSON to this file")
    ts.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    ts.add_argument("--ref", help="branch, tag or commit to check out")
    ts.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    ts.add_argument("--quiet", action="store_true")

    pp = sub.add_parser("prepare", help="download what a project's tests need, once, so that they can run in a closed container without the internet (Docker)")
    pp.add_argument("target", nargs="?", help="GitHub link, owner/repo or folder")
    pp.add_argument("--run-tests", action="store_true", help="then RUN THE REPOSITORY'S TESTS once in the closed container")
    pp.add_argument("--offline", action="store_true", help="download nothing: use what was prepared earlier, or say that it is missing")
    pp.add_argument("--timeout", type=int, default=600, help="with --run-tests: seconds allowed (default 600)")
    pp.add_argument("--list", action="store_true", help="show what has been prepared on this computer")
    pp.add_argument("--remove", action="store_true", help="delete everything that has been prepared on this computer")
    pp.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    pp.add_argument("--ref", help="branch, tag or commit to check out")
    pp.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    pp.add_argument("--quiet", action="store_true")

    rp = sub.add_parser("replay", help="run the tests of a stored repair again, before and after it, and compare with the evidence. RUNS THE REPOSITORY'S TESTS in a closed container")
    rp.add_argument("target", help="an evidence folder (codeghost-out/evidence, or one repair in it)")
    rp.add_argument("--repo", help="the repository: link or folder (default: where the evidence says it came from)")
    rp.add_argument("--offline", action="store_true", help="download nothing: the packages were prepared earlier")
    rp.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    rp.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    rp.add_argument("--quiet", action="store_true")

    mo = sub.add_parser("monitor", help="scan on a schedule and report what is new, resolved or long-open since the last run (trend dashboard)")
    mo.add_argument("target", help="GitHub link, owner/repo or folder")
    mo.add_argument("--state", default="codeghost-monitor.json", help="history file kept between runs (default codeghost-monitor.json)")
    mo.add_argument("--out", default="codeghost-monitor", help="folder for monitor.md, monitor.html and monitor.json")
    mo.add_argument("--fail-on-new", nargs="?", const="error", choices=["error", "warning", "any"], help="exit 10 when a new finding of at least this severity appeared (default error)")
    mo.add_argument("--min-severity", choices=["info", "warning", "error"], help="ignore findings below this severity")
    mo.add_argument("--no-record", action="store_true", help="compare and report but do not update the history file")
    mo.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    mo.add_argument("--ref", help="branch, tag or commit")
    mo.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    mo.add_argument("--quiet", action="store_true")

    gr = sub.add_parser("graph", help="code graph: what imports what, what calls what, blast radius of a file, import cycles, findings ranked by impact")
    gr.add_argument("target", help="GitHub link, owner/repo or folder")
    gr.add_argument("--out", help="write the whole graph as JSON to this file")
    gr.add_argument("--impact", metavar="FILE", help="list every file that depends on FILE (what a change to it can reach)")
    gr.add_argument("--cycles", action="store_true", help="list groups of files that import each other in a loop")
    gr.add_argument("--rank", action="store_true", help="scan for findings and rank files by findings x number of dependents")
    gr.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    gr.add_argument("--ref", help="branch, tag or commit")
    gr.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    gr.add_argument("--quiet", action="store_true")

    intl = sub.add_parser("intel", help="repository intelligence: languages, support tiers, dependencies, frameworks, entry points, auth and trust boundaries")
    intl.add_argument("target", help="GitHub link, owner/repo or folder")
    intl.add_argument("--out", help="write the full repository intelligence profile as JSON to this file")
    intl.add_argument("--max-files", type=int, default=10000, help="maximum source/manifest files to inspect (default: 10000)")
    intl.add_argument("--token", help="GitHub token for private repositories (or set GITHUB_TOKEN)")
    intl.add_argument("--ref", help="branch, tag or commit")
    intl.add_argument("--json", action="store_true", help="print one JSON object to stdout")
    intl.add_argument("--quiet", action="store_true")

    serve = sub.add_parser("serve", help="start the website (only when you ask for it)")
    serve.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))

    setup = sub.add_parser("setup", help="install requirements and download the local fix model (one time)")
    setup.add_argument("--size", choices=["1.5b", "3b", "7b"], default="1.5b")
    setup.add_argument("--no-model", action="store_true", help="install packages only")

    upd = sub.add_parser("update-db", help="download the OSV vulnerability database (PyPI, npm, Maven, Go, crates.io) for offline use")
    upd.add_argument("--ecosystems", nargs="+", default=None, help="subset of: PyPI npm Maven Go crates.io (default: all)")
    upd.add_argument("--db", help="database file (default ~/.codeghost/osv.sqlite or $CODEGHOST_OSV_DB)")
    upd.add_argument("--mirror", help="download from this base URL instead of osv.dev's bucket (for an internal mirror)")
    upd.add_argument("--include-malware", action="store_true", help="also keep MAL- reports about malicious packages")

    sub.add_parser("doctor", help="check that everything needed is installed")
    return ap


def cmd_fix(args: argparse.Namespace, scan_only: bool = False) -> int:
    from codeghost_core.pipeline import PipelineError, permissions_for, start_request

    if getattr(args, "model_path", None):
        args.model_path = str(Path(args.model_path).resolve())

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    asker = None
    if getattr(args, "ask", False) or getattr(args, "ask_all", False):
        if scan_only or not sys.stdin.isatty():
            print("codeghost: --ask needs an interactive terminal (and `fix`, not `scan`). "
                  "Run it from a terminal, or use the website to review fixes.", file=sys.stderr)
            return 2
        from codeghost_core.ask_cli import make_asker
        asker = make_asker()

    options = {k: getattr(args, k, None) or None for k in _FIX_OPTIONS}
    options.update(use_model=not getattr(args, "no_model", False), write_tree=not getattr(args, "no_folder", False),
                   candidates=getattr(args, "candidates", 3), sandbox=getattr(args, "sandbox", None), ask=(asker is not None) or None)
    if options["pr"]:
        options["pr_branch"] = args.pr_branch
    try:
        job = start_request("scan" if scan_only else "fix", args.target, args.out, options=options, permissions=permissions_for(options),
                            token=args.token, ask=asker, keep_when_stopped=True, log=log)
    except PipelineError as exc:
        print(f"codeghost: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        _say_how_to_resume(args)
        return 1
    except Exception:
        _say_how_to_resume(args)
        raise
    return _finish_fix(args, job, scan_only)


_FIX_OPTIONS = ("in_place", "run_tests", "full_history", "ref", "baseline", "update_baseline", "min_severity", "verify_tests", "history", "sbom",
                "install_deps", "ask_all", "cache_dir", "allow_major_upgrades", "model_path", "pr")


def _say_how_to_resume(args: argparse.Namespace) -> None:
    from codeghost_core.pipeline import _repo_name
    out = args.out or Path("codeghost-out") / _repo_name(args.target if "://" in args.target else str(Path(args.target).resolve()))
    print(f"codeghost: stopped. Continue from the last finished step with:  {_cmd()} resume {out}", file=sys.stderr)


def _finish_fix(args: argparse.Namespace, job, scan_only: bool) -> int:
    """Print the result of a scan or fix and choose the exit code."""
    from codeghost_core.pipeline import human_summary
    run, pr_url, pr_failed = job.run, job.pull_request, bool(job.publish_error)
    if pr_failed:
        print(f"codeghost: could not open a pull request: {job.publish_error}", file=sys.stderr)
        print("The corrected repo and patch were still written.", file=sys.stderr)
    elif job.options.get("pr") and not pr_url:
        print("codeghost: no pull request opened: There are no fixes to publish.", file=sys.stderr)

    if args.json:
        data = run.to_dict()
        if pr_url:
            data["pull_request"] = pr_url
        print(json.dumps(data, indent=2))
    else:
        print(human_summary(run))
        if pr_url:
            print(f"  Pull request: {pr_url}")

    if pr_failed:
        return 1                    # --pr was asked for and did not happen: a CI job must not look green
    if getattr(args, "strict", False):
        left = run.findings_remaining if not scan_only else run.errors_before
        if left:
            return EXIT_PARTIAL
    return 0


def cmd_do(args: argparse.Namespace) -> int:
    """A request in a simple sentence. It becomes one of the existing commands, or a question."""
    from codeghost_core.brain import BrainError, PermissionNeeded, check_permissions, new_task
    from codeghost_core.brain.planner import understand
    from codeghost_core.brain.tools import TOOLS
    u = understand(args.sentence, args.target)
    if u.question:
        print(f"codeghost: {u.question}", file=sys.stderr)
        return 2
    task = new_task(u.action, u.target, u.options, args.allow, args.sentence)
    if not args.quiet or args.plan:
        print(f"Understood: {u.action} {u.target}", file=sys.stderr)
        for note in u.notes:
            print(f"  Note: {note}", file=sys.stderr)
        for n, step in enumerate(task.plan, 1):
            asks = f"   [needs --allow {step.needs}]" if step.needs else ""
            print(f"  {n}. {TOOLS[step.name].does}{asks}", file=sys.stderr)
    if args.plan:
        return 0
    try:
        check_permissions(task)
    except PermissionNeeded as exc:
        print(f"codeghost: {exc}", file=sys.stderr)
        return 2
    command = [u.action, u.target] + (["--out", args.out] if args.out else []) + (["--json"] if args.json else []) + (["--quiet"] if args.quiet else [])
    if u.action in ("fix", "investigate") and args.no_model:
        command.append("--no-model")
    flags = {"verify_tests": "--verify-tests", "pr": "--pr", "in_place": "--in-place"}
    return main(command + [flags[o] for o in u.options])


def cmd_resume(args: argparse.Namespace) -> int:
    from codeghost_core.brain import stopped_task
    from codeghost_core.pipeline import PipelineError, resume_request

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    task = stopped_task(Path(args.out))
    asker = None
    if task is not None and task.options.get("ask") and sys.stdin.isatty():
        from codeghost_core.ask_cli import make_asker
        asker = make_asker()
    try:
        job = resume_request(args.out, permissions=args.allow, token=args.token, ask=asker, log=log)
    except PipelineError as exc:
        print(f"codeghost: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("codeghost: stopped again. Continue with the same command.", file=sys.stderr)
        return 1
    if task.action == "investigate":
        args.out = str(job.out)
        return _finish_investigate(args, job.result)
    return _finish_fix(args, job, scan_only=task.action == "scan")


def cmd_investigate(args: argparse.Namespace) -> int:
    from codeghost_core.agents.orchestrator import run_agents
    from codeghost_core.pipeline import PipelineError

    model_path = str(Path(args.model_path).resolve()) if getattr(args, "model_path", None) else None

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    try:
        res = run_agents(args.target, args.out, max_cases=args.max_cases, use_model=not args.no_model, token=args.token or os.environ.get("GITHUB_TOKEN"),
                         ref=args.ref, candidates=args.candidates, model_path=model_path, log=log, keep_when_stopped=True)
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        _say_how_to_resume(args)
        return 1
    return _finish_investigate(args, res)


def _finish_investigate(args: argparse.Namespace, res: dict) -> int:
    from codeghost_core.agents.orchestrator import STATUS_TEXT
    if args.json:
        print(json.dumps(res, indent=1))
        return 0
    print(f"{res['findings']} findings investigated in {res['seconds']} s")
    for k, text in STATUS_TEXT.items():
        print(f"  {res['by_status'][k]:>5}  {text}")
    v = res["verification"]
    print(f"patch applies to a fresh copy: {'yes' if v.get('applied') else 'NO'}; findings in changed files {v.get('findings_before', 0)} -> {v.get('findings_after', 0)}")
    print(f"report: {Path(args.out) / 'agent-report.md'}\npatch for you to review and apply: {Path(args.out) / 'agent-approved.patch'}\nnothing was applied, pushed or opened as a pull request")
    return 0


def cmd_tests(args: argparse.Namespace) -> int:
    import json as _json
    import tempfile
    from codeghost_core.analysis.codegraph import build_graph
    from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir
    from codeghost_core.closed import default_sandbox
    from codeghost_core.testing import flaky as fl
    from codeghost_core.testing import select as sl

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    if not (args.base or args.files or args.untested or args.flaky or args.rerun):
        print("error: choose at least one of --base, --files, --untested, --flaky, --rerun", file=sys.stderr)
        return 2
    out: dict = {}
    with tempfile.TemporaryDirectory(prefix="codeghost-tests-") as tmp:
        work = Path(tmp) / "repo"
        try:
            prepare_workdir(normalize_target(args.target), work, token=args.token or os.environ.get("GITHUB_TOKEN"), ref=args.ref,
                            full_history=bool(args.base))
        except PipelineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        graph = build_graph(work)
        selected: list = []
        if args.base or args.files:
            try:
                if args.files:
                    changed = list(args.files)
                else:                     # a local checkout is asked directly (read-only), so uncommitted edits count as changes
                    src = Path(normalize_target(args.target))
                    changed = sl.changed_files(src if (src.is_dir() and (src / ".git").exists()) else work, args.base)
            except Exception as exc:      # unknown ref, shallow history, not a git repository
                print(f"error: could not list changed files against {args.base}: {exc}", file=sys.stderr)
                return 1
            symbols = {}
            if args.base and not args.files:
                try:
                    symbols = sl.symbols_for_changes(src if (src.is_dir() and (src / ".git").exists()) else work, args.base, changed)
                except Exception:
                    symbols = {}          # no symbol evidence: fall back to file-level tiers
            sel = sl.select_tests(work, changed, graph, symbols=symbols, focus=args.focus, top=args.top)
            out["selection"] = sel.to_dict()
            selected = sel.paths()
        if args.untested:
            out["untested"] = sl.untested_files(work, graph)
        if args.flaky:
            out["flaky_patterns"] = [f.to_dict() for f in fl.scan_flaky_patterns(work, only=selected or None)]
        if args.rerun:
            tests = selected or sorted(f for f in graph.files if sl.is_test_file(f))
            log(f"RUNNING the repository's tests {args.rerun} times ({'in a closed container' if (args.sandbox or default_sandbox()) == 'docker' else 'on this machine'})")
            out["rerun"] = fl.rerun(work, tests, runs=args.rerun, timeout=args.timeout, sandbox=args.sandbox,
                                    install_deps=args.install_deps, log=log).to_dict()
    if args.out:
        Path(args.out).write_text(_json.dumps(out, indent=1), encoding="utf-8")
    if args.json:
        print(_json.dumps(out, indent=1))
        return 0
    if "selection" in out:
        s = out["selection"]
        shown = [t for t in s["tests"] if t.get("focused")] if s.get("focus") else s["tests"]
        if s.get("top"):
            shown = shown[:s["top"]]
        print(f"{len(s['changed'])} changed files -> {s['all_affected_count']} tests can reach them, {s['focused_count']} focused"
              + (" (showing focused only)" if s.get("focus") else " (--focus shows only those)"))
        for t in shown:
            print(f"  {t['path']}   [{', '.join(t['why'])}; {t.get('tier', '')}{', ' + str(t['distance']) + ' hops' if t.get('distance') else ''}]  via {', '.join(t['via'][:3])}")
        for c, cmd in s["commands"].items():
            print(f"  run ({c}): {cmd}")
        if s["untested"]:
            print("changed files with no candidate test: " + ", ".join(u["path"] for u in s["untested"]))
    if "untested" in out:
        print(f"\nsource files no test reaches (top {len(out['untested'])}, most depended-on first):")
        for u in out["untested"]:
            print(f"  {u['path']}  ({u['dependents']} dependents, {u['functions']} functions)")
    if "flaky_patterns" in out:
        rows = out["flaky_patterns"]
        print(f"\n{len(rows)} flaky-test risk patterns (a pattern is a risk, not proof)")
        for r in rows[:40]:
            print(f"  {r['path']}:{r['line']} {r['rule_id']}: {r['snippet']}")
        if len(rows) > 40:
            print(f"  ... and {len(rows) - 40} more (use --json or --out)")
    if "rerun" in out:
        r = out["rerun"]
        if not r["ran"]:
            print(f"\nrerun did not run: {r['note']}")
        else:
            print(f"\nrerun: {r['runs']} runs of {r['suite']}; {len(r['flaky'])} flaky, {len(r['always_failing'])} always failing, {r['stable_passing']} stable")
            for f in r["flaky"]:
                print(f"  FLAKY {f['test']}: passed {f['passed_runs']}x, failed {f['failed_runs']}x")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    import json as _json
    from codeghost_core import monitor as mon
    from codeghost_core.pipeline import PipelineError

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    try:
        res = mon.run_monitor(args.target, Path(args.state), Path(args.out), token=args.token or os.environ.get("GITHUB_TOKEN"), ref=args.ref,
                              min_severity=args.min_severity, record_state=not args.no_record, log=log)
    except (PipelineError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    r, snap = res["result"], res["result"]["snapshot"]
    levels = {"error": ("error",), "warning": ("error", "warning"), "any": ("error", "warning", "info")}
    bad = [f for f in r["new"] if f["severity"] in levels.get(args.fail_on_new or "error", ())]
    out = {"name": res["name"], "snapshot": snap, "first_run": r["first_run"], "new": len(r["new"]), "resolved": len(r["resolved"]),
           "persisting": len(r["persisting"]), "outputs": res["outputs"], "state": res["state"]}
    if args.json:
        print(_json.dumps(out, indent=1))
    else:
        print(f"{res['name']}: {snap['total']} open ({snap['by_severity']['error']} errors, {snap['by_severity']['warning']} warnings)"
              + ("  [first run, recorded as the starting point]" if r["first_run"] else f"; {len(r['new'])} new, {len(r['resolved'])} resolved, {len(r['persisting'])} still open"))
        for f in r["new"][:15]:
            print(f"  NEW {f['severity']:7} {f['file_path']}:{f['line']} {f['rule_id']}")
        print(f"report: {res['outputs']['html']}")
    return 10 if (args.fail_on_new and bad and not r["first_run"]) else 0


def cmd_prepare(args: argparse.Namespace) -> int:
    import tempfile
    from codeghost_core import closed
    from codeghost_core.closed import environments as pr
    from codeghost_core.healing import test_gate as tg
    from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    if not (args.target or args.list or args.remove):
        print("error: name a repository, or use --list or --remove", file=sys.stderr)
        return 2
    why = closed.unavailable()
    if why:
        print(f"codeghost: {why}", file=sys.stderr)
        return 1
    if args.remove:
        print(f"removed {pr.remove_all()} prepared environment(s)")
        return 0
    if args.list:
        found = pr.prepared()
        if args.json:
            print(json.dumps([e.to_dict() for e in found], indent=1))
        else:
            for e in found:
                print(f"{e.created}  {e.image:<34} {len(e.packages):>4} packages  {sum(d['bytes'] for d in e.downloads) / 1e6:6.1f} MB downloaded  {e.key[:12]}")
            print(f"{len(found)} prepared environment(s); delete them with --remove")
        return 0
    out: dict = {"target": args.target, "status": "no_tests", "reason": ""}
    with tempfile.TemporaryDirectory(prefix="codeghost-prepare-") as tmp:
        work = Path(tmp) / "repo"
        try:
            prepare_workdir(normalize_target(args.target), Path(tmp) / "get", token=args.token or os.environ.get("GITHUB_TOKEN"), ref=args.ref)
        except PipelineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        tg.copy_without_escaping_links(Path(tmp) / "get", work, ignore=tg.IGNORE_COPY)
        suite = tg.detect_suite(work, work / closed.container.REPORT, lambda tool: tool)
        if suite is None:
            other = tg.unsupported_runner(work)
            out["reason"] = f"This looks like a {other} project, which is not supported yet." if other else "No tests were found (pytest, npm test, go test or Maven)."
        else:
            env = closed.prepare(suite.kind, work, log=log, offline=args.offline or None)
            out.update(status="ready" if env.ready else "not_prepared", reason=env.reason, environment=env.to_dict())
            if env.ready and args.run_tests:
                log("Running the project's tests in a closed container (this executes the repository's code)")
                r = tg.run_suite(work, suite, args.timeout, "docker", log=log)
                passed, failed = (len(r.passed), len(r.failed)) if r.per_test else r.counted
                works = r.ran and (passed > 0 or r.ok)
                out["tests"] = {"ran": r.ran, "all_passed": r.ok, "passed": passed, "failed": failed, "per_test": r.per_test, "seconds": r.seconds,
                                "note": r.note, "missing": [p.to_dict() for p in r.environment], "failed_tests": sorted(r.failed)[:200]}
                out["status"] = "tested" if works else "tests_did_not_run"
                out["reason"] = "" if works else " ".join(p.message for p in r.environment[:3]) or r.note or "No test passed."
    if args.json:
        print(json.dumps(out, indent=1))
    else:
        env_d = out.get("environment") or {}
        print({"ready": "Ready: the tests can now run without the internet.", "not_prepared": "Not prepared.", "no_tests": "Nothing to prepare.",
               "tested": "The tests ran in a closed container.", "tests_did_not_run": "Prepared, but no test could pass."}[out["status"]], out["reason"])
        if env_d.get("ready"):
            print(f"  {env_d['image']}, {len(env_d['packages'])} packages" + (", prepared earlier" if env_d["reused"] else f", prepared in {env_d['seconds']} s"))
        for note in env_d.get("notes", []):
            print(f"  Note: {note}")
        if out.get("tests"):
            t = out["tests"]
            print(f"  {t['passed']} passed, {t['failed']} failed" if t["passed"] or t["failed"] else "  passed" if t["all_passed"] else "  failed", f"({t['seconds']} s)")
    return 0 if out["status"] in ("ready", "tested") else EXIT_PARTIAL


def cmd_replay(args: argparse.Namespace) -> int:
    import tempfile
    from codeghost_core import evidence
    from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    root = Path(args.target)
    folders = [root] if (root / "repair.json").is_file() else sorted(p.parent for p in root.glob("*/repair.json"))
    if not folders:
        print(f"error: no repair.json in {root}", file=sys.stderr)
        return 2
    results = []
    with tempfile.TemporaryDirectory(prefix="codeghost-replay-", ignore_cleanup_errors=True) as tmp:
        copies: dict = {}
        for folder in folders:
            target, commit = (args.repo, None) if args.repo else evidence.source_of(folder)
            if not target or (not args.repo and not target.startswith("https://")):
                print(f"error: {folder.name} was made from a folder; name it with --repo", file=sys.stderr)
                return 2
            if (target, commit) not in copies:
                copies[(target, commit)] = Path(tmp) / f"repo{len(copies)}"
                try:
                    prepare_workdir(normalize_target(target), copies[(target, commit)], token=args.token or os.environ.get("GITHUB_TOKEN"), ref=commit)
                except PipelineError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 1
            results.append(evidence.replay(folder, copies[(target, commit)], offline=args.offline, log=log))
    if args.json:
        print(json.dumps(results, indent=1))
    else:
        says = {"same": "SAME: every recorded test has the same result again", "different": "DIFFERENT", "not_replayed": "NOT REPLAYED"}
        for r in results:
            print(f"{Path(r['evidence']).name}: {says[r['status']]}{': ' + r['reason'] if r['reason'] else ''}")
            for part in ("before", "after"):
                if f"{part}_counts" in r:
                    print(f"  {part} the repair: {r[f'{part}_counts'][0]} passed, {r[f'{part}_counts'][1]} failed")
                for line in r[part][:10]:
                    print(f"    {line}")
            for line in r["conditions"]:
                print(f"  Note: {line}")
    return 0 if all(r["status"] == "same" for r in results) else 1 if any(r["status"] == "not_replayed" for r in results) else EXIT_PARTIAL


def cmd_graph(args: argparse.Namespace) -> int:
    import json as _json
    import tempfile
    from codeghost_core.analysis.codegraph import build_graph, rank_with_findings
    from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    with tempfile.TemporaryDirectory(prefix="codeghost-graph-") as tmp:
        work = Path(tmp) / "repo"
        try:
            prepare_workdir(normalize_target(args.target), work, token=args.token or os.environ.get("GITHUB_TOKEN"), ref=args.ref)
        except PipelineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        graph = build_graph(work)
        out: dict = {"summary": graph.summary()}
        if args.impact:
            key = args.impact.replace("\\", "/")
            if key not in graph.files:
                print(f"error: {key} is not a source file of this repository", file=sys.stderr)
                return 2
            out["impact"] = {"file": key, "direct": sorted(graph.reverse_files().get(key, ())), "all": sorted(graph.dependents(key))}
        if args.cycles:
            out["cycles"] = graph.cycles()
        if args.rank:
            from codeghost_core.analysis.universal_scanner import scan_repository_all_files
            log("scanning for findings...")
            out["ranking"] = rank_with_findings(graph, scan_repository_all_files(work).errors)[:25]
        if args.out:
            Path(args.out).write_text(_json.dumps(graph.to_dict()), encoding="utf-8")
            out["graph_file"] = str(Path(args.out).resolve())
    if args.json:
        print(_json.dumps(out, indent=1))
        return 0
    s = out["summary"]
    print(f"{s['files']} source files, {s['functions']} functions, {s['import_edges']} import edges, {s['call_edges']} call edges "
          f"({s['low_confidence_calls']} of them low confidence), {s['cycles']} import cycles")
    print("most depended-on files: " + ", ".join(f"{p} ({n})" for p, n in s["most_depended_on"]))
    if "impact" in out:
        i = out["impact"]
        print(f"\n{i['file']}: {len(i['direct'])} files import it directly, {len(i['all'])} are reached in total")
        for f in i["all"][:40]:
            print("  " + f)
    for group in out.get("cycles", [])[:20]:
        print("\ncycle: " + " <-> ".join(group[:8]) + (" ..." if len(group) > 8 else ""))
    if "ranking" in out:
        print("\nfiles to look at first (findings x dependents):")
        for r in out["ranking"][:15]:
            print(f"  {r['score']:>7}  {r['file']}  ({r['findings']} findings, {r['dependents']} dependents)")
    if "graph_file" in out:
        print(f"\ngraph written to {out['graph_file']}")
    return 0


def cmd_intel(args: argparse.Namespace) -> int:
    import json as _json
    import tempfile
    from codeghost_core.intelligence import build_repository_profile
    from codeghost_core.pipeline import PipelineError, normalize_target, prepare_workdir

    with tempfile.TemporaryDirectory(prefix="codeghost-intel-") as tmp:
        work = Path(tmp) / "repo"
        try:
            target = normalize_target(args.target)
            if Path(target).is_dir() and not args.ref:
                work = Path(target)
            else:
                prepare_workdir(target, work, token=args.token or os.environ.get("GITHUB_TOKEN"), ref=args.ref)
        except PipelineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        profile = build_repository_profile(work, max_files=max(1, int(args.max_files)))
        out = profile.to_dict()
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(_json.dumps(out, indent=2), encoding="utf-8")
            out["profile_file"] = str(out_path.resolve())
    if args.json:
        print(_json.dumps(out, indent=1))
        return 0
    print(f"Repository intelligence ({out['repo_name']}): {out['files_total']} files scanned "
          f"({out['files_excluded_generated']} generated/vendored excluded), "
          f"{len(out['languages'])} languages, {len(out['dependencies'])} dependencies, "
          f"{len(out['frameworks'])} frameworks, {len(out['entry_points'])} entry points, "
          f"{len(out['auth_boundaries'])} auth boundaries, {len(out['trust_boundaries'])} trust boundaries, "
          f"{len(out['infra_assets'])} infra assets")
    for lang in out.get("languages", [])[:10]:
        print(f"  {lang['language']:<12} {lang['files']:>4} files   support={lang['support_tier']}")
    if out.get("frameworks"):
        print("Frameworks: " + ", ".join(f"{f['framework']} ({f['category']})" for f in out["frameworks"][:10]))
    if out.get("trust_boundaries"):
        print("Trust boundaries: " + ", ".join(tb["boundary_type"] for tb in out["trust_boundaries"][:10]))
    if "profile_file" in out:
        print(f"\nprofile written to {out['profile_file']}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    if not (ROOT / "frontend" / "dist").exists():
        print("The website is not built yet. Run:  cd frontend && npm install && npm run build   then try again.\n"
              "(The command line does not need the website: `python codeghost.py fix <repo>`.)", file=sys.stderr)
        return 1
    try:
        import uvicorn
    except ImportError:
        print("Install the web requirements first:  pip install -r requirements-web.txt", file=sys.stderr)
        return 1
    print(f"CodeGhost website: http://{args.host}:{args.port}")
    uvicorn.run("codeghost_core.api.app:app", host=args.host, port=args.port)
    return 0


def cmd_setup(args: argparse.Namespace) -> int:
    reqs = ROOT / "requirements-cli.txt"
    if reqs.is_file():                      # a source checkout; with `pip install codeghost` the packages are already there
        print("Installing packages...")
        if subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(reqs)]).returncode != 0:
            print("pip install failed. Try adding --break-system-packages or use a virtual environment.", file=sys.stderr)
            return 1
    if args.no_model:
        return 0
    print("Installing the local model engine (llama-cpp-python)...")
    engine = [sys.executable, "-m", "pip", "install", "-q", "llama-cpp-python>=0.3.0", "huggingface_hub>=0.24",
              "--extra-index-url", "https://abetlen.github.io/llama-cpp-python/whl/cpu"]        # prebuilt CPU wheels, no compiler needed
    if subprocess.run(engine).returncode != 0:
        print("Could not install the model engine (it may need a C++ compiler). CodeGhost still works with its built-in rules; "
              "see README 'The built-in repair model' to add the model later.", file=sys.stderr)
        return 0
    from codeghost_core.healing.model_download import license_note
    if license_note(args.size):
        print(license_note(args.size))
    print(f"Downloading the {args.size} fix model (one time, runs offline afterwards)...")
    return subprocess.run([sys.executable, "-m", "codeghost_core.healing.model_download", "--size", args.size],
                          cwd=str(ROOT) if (ROOT / "codeghost.py").is_file() else None).returncode


def cmd_review(args: argparse.Namespace) -> int:
    from codeghost_core import review as rv

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr, flush=True)

    try:
        res = rv.review_repo(args.target, args.base, args.out, min_severity=args.min_severity, with_fixes=not args.no_fixes,
                             max_comments=args.max_comments, log=log)
        if args.post:
            token = args.token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            pr = args.pr_number or int(os.environ.get("CODEGHOST_PR_NUMBER") or 0)
            if not token or not pr:
                print("codeghost: --post needs a token (GITHUB_TOKEN) and --pr-number.", file=sys.stderr)
                return 2
            try:
                slug = rv.repo_slug(Path(args.target).resolve(), args.repo)
                rv.post_review(res, slug, pr, token, args.head_sha or os.environ.get("CODEGHOST_HEAD_SHA"), args.max_comments, log)
            except (rv.ReviewError, OSError) as exc:      # e.g. a fork's read-only token: the findings are still in the report
                print(f"codeghost: could not post the review: {exc}", file=sys.stderr)
    except rv.ReviewError as exc:
        print(f"codeghost: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:                      # PipelineError and friends
        print(f"codeghost: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"base": res.base, "findings": res.findings, "errors": res.errors, "with_fix": res.with_fix,
                          "posted": res.posted, "skipped_existing": res.skipped_existing, "outputs": res.outputs,
                          "comments": [{"path": c.path, "line": c.line, "severity": c.severity, "rule_id": c.rule_id,
                                        "suggestion": c.suggestion} for c in res.comments]}, indent=2))
    else:
        print(res.summary)
        for c in res.comments[:20]:
            print(f"  {c.severity:7} {c.path}:{c.line} {c.rule_id}{'  (suggested fix)' if c.suggestion else ''}")
        if res.posted:
            print(f"Posted {res.posted} comment(s) on the pull request.")
        for label, path in res.outputs.items():
            print(f"  {label}: {path}")
    return EXIT_PARTIAL if args.strict and res.errors else 0


def cmd_update_db(args: argparse.Namespace) -> int:
    from codeghost_core.analysis import osv
    path = Path(args.db) if args.db else osv.default_db_path()
    ecos = args.ecosystems or list(osv.ECOSYSTEMS)
    bad = [e for e in ecos if e not in osv.ECOSYSTEMS]
    if bad:
        print(f"Unknown ecosystem {bad}. Choose from: {' '.join(osv.ECOSYSTEMS)}", file=sys.stderr)
        return 2
    try:
        counts = osv.update_db(ecos, path, base_url=args.mirror or osv.BASE_URL, include_malware=args.include_malware, log=lambda m: print(m, file=sys.stderr, flush=True))
    except OSError as exc:
        print(f"codeghost: could not download the database: {exc}", file=sys.stderr)
        return 1
    print(f"Vulnerability database ready: {path}  ({', '.join(f'{k}: {v}' for k, v in counts.items())})")
    return 0


def cmd_doctor(_: argparse.Namespace) -> int:
    ok = True

    def check(label: str, passed: bool, hint: str = "") -> None:
        nonlocal ok
        ok = ok and passed
        print(f"  [{'ok' if passed else '!!'}] {label}" + ("" if passed else f"   -> {hint}"))

    print("CodeGhost doctor")
    check("Python 3.10+", sys.version_info >= (3, 10), "install Python 3.10 or newer")
    check("git", bool(_which("git")) and subprocess.run(["git", "--version"], capture_output=True).returncode == 0,
          "install git: https://git-scm.com/downloads")
    try:
        import tree_sitter  # noqa: F401
        scanner = True
    except ImportError:
        scanner = False
    check("scanner packages", scanner, f"{_cmd()} setup")
    try:
        import llama_cpp  # noqa: F401
        engine = True
    except ImportError:
        engine = False
    check("local model engine (llama-cpp-python)", engine, f"{_cmd()} setup  (fixes still work with built-in rules only)")
    path = Path("model")
    try:
        from codeghost_core.healing.local_model import resolve_model_path
        path = resolve_model_path()
        model = path.exists()
    except Exception:
        model = False
    check(f"local model file ({path.name})" if model else "local model file", model, f"{_cmd()} setup  (rules-only mode still works)")
    try:
        from codeghost_core.analysis import osv
        db = osv.get_db()
        have = ", ".join(sorted(db._have)) if db else ""
    except Exception:
        db, have = None, ""
    print(f"  [{'ok' if db else '--'}] vulnerability database" + (f" ({have})" if db else f"  -> {_cmd()} update-db (without it a small built-in table is used)"))
    jdk = subprocess.run(["javac", "-version"], capture_output=True).returncode == 0 if _which("javac") else False
    print(f"  [{'ok' if jdk else '--'}] JDK (only needed to verify Java fixes with javac)")
    from codeghost_core.closed import unavailable
    why = unavailable()
    print(f"  [{'--' if why else 'ok'}] closed container for running a project's tests" + (f"  -> {why}" if why else " (Docker)"))
    return 0 if ok else 1


def _which(name: str) -> Optional[str]:
    from shutil import which
    return which(name)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command not in ("doctor", "setup", "update-db") and not _which("git"):
        from codeghost_core.pipeline import GIT_MISSING
        print(f"codeghost: {GIT_MISSING}", file=sys.stderr)
        return 1
    if args.command == "fix":
        return cmd_fix(args)
    if args.command == "scan":
        return cmd_fix(args, scan_only=True)
    if args.command == "investigate":
        return cmd_investigate(args)
    if args.command == "do":
        return cmd_do(args)
    if args.command == "resume":
        return cmd_resume(args)
    one_step = {"prepare": cmd_prepare, "replay": cmd_replay, "graph": cmd_graph, "intel": cmd_intel, "tests": cmd_tests, "monitor": cmd_monitor, "review": cmd_review}
    if args.command in one_step:
        from codeghost_core.brain import run_command
        from codeghost_core.brain.task import PUBLISH, RUN_CODE
        needs = ([RUN_CODE] if getattr(args, "rerun", None) or getattr(args, "run_tests", False) or args.command == "replay" else []) + ([PUBLISH] if getattr(args, "post", False) else [])
        return run_command(args.command, args.target or ".", lambda: one_step[args.command](args), permissions=needs, needs=needs)     # the flag is the permission
    if args.command == "serve":
        return cmd_serve(args)
    if args.command == "setup":
        return cmd_setup(args)
    if args.command == "update-db":
        return cmd_update_db(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
