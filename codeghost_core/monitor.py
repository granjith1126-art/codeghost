"""Continuous monitoring: scan on a schedule, remember what was found, report what changed.

Each run records a snapshot (date, commit, counts by severity) and the fingerprint of every open finding (file, rule and the
text of the line, so a finding keeps its identity when line numbers move). Comparing with the previous run gives:

* new findings (not seen before), resolved findings (seen before, gone now), persisting findings (with the date first seen);
* a history of totals that the dashboard draws as a trend.

The state is one small JSON file you keep (commit it, cache it in CI or store it as an artifact). Nothing is sent anywhere. Exit
code 10 with ``--fail-on-new`` lets a pipeline fail when something new and serious appears.
"""
from __future__ import annotations

import html
import json
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from codeghost_core.config import fingerprint

MAX_HISTORY = 400
SEVERITIES = ("error", "warning", "info")
SEV_COLOR = {"error": "#c0392b", "warning": "#d68910", "info": "#2e86c1"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def load_state(path: Path) -> dict:
    if not path.is_file():
        return {"version": 1, "history": [], "open": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"state file {path} is not valid JSON ({exc}); move it away to start a new history") from exc
    if not isinstance(data, dict) or not isinstance(data.get("history"), list) or not isinstance(data.get("open"), dict):
        raise ValueError(f"state file {path} is not a CodeGhost monitor file; move it away to start a new history")
    return data


def scan_findings(target: str, *, token: Optional[str] = None, ref: Optional[str] = None, min_severity: Optional[str] = None,
                  log: Callable[[str], None] = lambda m: None) -> dict:
    """Scan only (nothing is fixed or written to the repository). Returns {"commit", "name", "findings": [...]}."""
    from codeghost_core.pipeline import run_fix
    with tempfile.TemporaryDirectory(prefix="codeghost-monitor-") as tmp:
        run = run_fix(target, tmp, scan_only=True, use_model=False, token=token, ref=ref, write_tree=False, min_severity=min_severity, log=log)
        rows = json.loads(Path(tmp, "findings.json").read_text(encoding="utf-8")) if Path(tmp, "findings.json").is_file() else []
    return {"commit": run.commit, "name": run.name, "findings": rows}


def compare(state: dict, scan: dict, now: Optional[str] = None) -> dict:
    """Pure function: returns the snapshot to record, the new open map and the diff against the previous run."""
    now = now or _now()
    previous: Dict[str, dict] = state.get("open", {})
    current: Dict[str, dict] = {}
    for f in scan["findings"]:
        fp = f.get("fp") or fingerprint(f["file_path"], f["rule_id"], f.get("snippet") or f.get("message", ""))
        if fp in current:                       # the same line pattern twice in one file counts once
            continue
        current[fp] = {"file_path": f["file_path"], "line": f.get("line", 0), "rule_id": f["rule_id"], "severity": f.get("severity", "warning"),
                       "message": (f.get("message") or "").splitlines()[0][:200] if f.get("message") else "",
                       "first_seen": previous.get(fp, {}).get("first_seen", now)}
    new = [dict(v, fp=k) for k, v in current.items() if k not in previous]
    resolved = [dict(v, fp=k) for k, v in previous.items() if k not in current]
    persisting = [dict(v, fp=k) for k, v in current.items() if k in previous]

    # Milestone 8 historical security intelligence: detect regressions (reopened), hotspot modules & recurring rules
    prev_resolved_fps = set(state.get("resolved_fps", []))
    reopened = [r for r in new if r["fp"] in prev_resolved_fps]
    file_counts = Counter(v["file_path"] for v in current.values())
    prev_hotspots: Dict[str, int] = dict(state.get("module_hits", {}))
    for fpath, cnt in file_counts.items():
        prev_hotspots[fpath] = prev_hotspots.get(fpath, 0) + cnt
    hotspot_modules = [{"file_path": p, "cumulative_findings": c} for p, c in Counter(prev_hotspots).most_common(10)]

    rule_counts = Counter(v["rule_id"] for v in current.values())
    prev_rules: Dict[str, int] = dict(state.get("rule_hits", {}))
    for rid, cnt in rule_counts.items():
        prev_rules[rid] = prev_rules.get(rid, 0) + cnt
    recurring_rules = [{"rule_id": r, "cumulative_occurrences": c} for r, c in Counter(prev_rules).most_common(10)]

    sev = Counter(v["severity"] for v in current.values())
    snapshot = {"at": now, "commit": scan.get("commit", ""), "total": len(current), "by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
                "new": len(new), "resolved": len(resolved), "reopened": len(reopened)}
    order = {"error": 0, "warning": 1, "info": 2}
    key = lambda r: (order.get(r["severity"], 3), r["file_path"], r["line"])
    return {
        "snapshot": snapshot,
        "open": current,
        "new": sorted(new, key=key),
        "resolved": sorted(resolved, key=key),
        "persisting": sorted(persisting, key=lambda r: (r["first_seen"], key(r))),
        "reopened": sorted(reopened, key=key),
        "intelligence": {
            "reopened_count": len(reopened),
            "hotspot_modules": hotspot_modules,
            "recurring_rules": recurring_rules,
            "resolved_cumulative": int(state.get("resolved_cumulative", 0)) + len(resolved),
        },
        "_next_resolved_fps": sorted((prev_resolved_fps - set(current)) | {r["fp"] for r in resolved}),
        "_next_module_hits": prev_hotspots,
        "_next_rule_hits": prev_rules,
        "first_run": not state.get("history"),
    }


def record(state: dict, result: dict) -> dict:
    state = dict(state)
    state["history"] = (list(state.get("history", [])) + [result["snapshot"]])[-MAX_HISTORY:]
    state["open"] = result["open"]
    state["resolved_fps"] = result.get("_next_resolved_fps", state.get("resolved_fps", []))
    state["module_hits"] = result.get("_next_module_hits", state.get("module_hits", {}))
    state["rule_hits"] = result.get("_next_rule_hits", state.get("rule_hits", {}))
    state["resolved_cumulative"] = result.get("intelligence", {}).get("resolved_cumulative", state.get("resolved_cumulative", 0))
    state["version"] = 2
    return state


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    tmp.replace(path)


# ------------------------------------------------------------------------------------------------ reports
def _days_since(then: str, now: str) -> int:
    try:
        return max(0, (datetime.fromisoformat(now) - datetime.fromisoformat(then)).days)
    except ValueError:
        return 0


def to_markdown(name: str, result: dict, history: List[dict], top: int = 25) -> str:
    s = result["snapshot"]
    now = s["at"]
    lines = [f"# CodeGhost monitor: {name}", "",
             f"Scanned {now} at commit `{s['commit'][:10]}`: **{s['total']}** open findings "
             f"({s['by_severity']['error']} errors, {s['by_severity']['warning']} warnings, {s['by_severity']['info']} info).", ""]
    if result["first_run"]:
        lines += ["First run: everything below is recorded as the starting point. The next run reports what is new or resolved.", ""]
    else:
        lines += [f"Since the previous run: **{len(result['new'])} new**, **{len(result['resolved'])} resolved**, {len(result['persisting'])} still open.", ""]
    if len(history) > 1:
        lines += ["| Run | Commit | Total | Errors | Warnings | New | Resolved |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {h['at'][:10]} | `{h['commit'][:7]}` | {h['total']} | {h['by_severity']['error']} | {h['by_severity']['warning']} | {h.get('new', '')} | {h.get('resolved', '')} |"
                  for h in history[-10:]]
        lines.append("")

    def table(title: str, rows: List[dict], age: bool = False) -> None:
        if not rows:
            return
        lines.extend([f"## {title} ({len(rows)})", "", "| Severity | Where | Rule | " + ("Open for | " if age else "") + "What |", "|---|---|---|" + ("---|" if age else "") + "---|"])
        for r in rows[:top]:
            msg = r["message"].replace("|", "\\|")
            lines.append(f"| {r['severity']} | `{r['file_path']}:{r['line']}` | {r['rule_id']} | " + (f"{_days_since(r['first_seen'], now)} days | " if age else "") + f"{msg} |")
        if len(rows) > top:
            lines.append(f"\n... and {len(rows) - top} more (see the JSON).")
        lines.append("")

    if not result["first_run"]:
        table("New since the previous run", result["new"])
        table("Resolved since the previous run", result["resolved"])
    table("Open the longest", [r for r in result["persisting"]] if not result["first_run"] else sorted(result["open"].values(), key=lambda r: ({"error": 0, "warning": 1}.get(r["severity"], 2), r["file_path"])), age=not result["first_run"])
    return "\n".join(lines) + "\n"


def to_html(name: str, result: dict, history: List[dict], top: int = 40) -> str:
    """One self-contained page: no scripts, no external files. Every value from the repository is escaped."""
    e = html.escape
    s = result["snapshot"]
    W, H, PAD = 640, 180, 28
    pts = history[-60:]
    peak = max([h["total"] for h in pts] + [1])

    def xy(i: int, v: int):
        x = PAD + (W - 2 * PAD) * (i / max(len(pts) - 1, 1))
        return round(x, 1), round(H - PAD - (H - 2 * PAD) * (v / peak), 1)

    svg = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Open findings over time" style="width:100%;max-width:{W}px">',
           f'<line x1="{PAD}" y1="{H - PAD}" x2="{W - PAD}" y2="{H - PAD}" stroke="#bbb"/><text x="{PAD}" y="14" font-size="11" fill="#666">peak {peak}</text>']
    for sev in SEVERITIES[:2]:
        if len(pts) >= 2:
            path = " ".join(("M" if i == 0 else "L") + "%s,%s" % xy(i, h["by_severity"][sev]) for i, h in enumerate(pts))
            svg.append(f'<path d="{path}" fill="none" stroke="{SEV_COLOR[sev]}" stroke-width="2"/>')
        elif pts:
            cx, cy = xy(0, pts[0]["by_severity"][sev])
            svg.append(f'<circle cx="{cx}" cy="{cy}" r="4" fill="{SEV_COLOR[sev]}"/>')
    svg.append(f'<text x="{PAD}" y="{H - 8}" font-size="11" fill="#666">{e(pts[0]["at"][:10]) if pts else ""}</text>'
               f'<text x="{W - PAD}" y="{H - 8}" font-size="11" fill="#666" text-anchor="end">{e(pts[-1]["at"][:10]) if pts else ""}</text></svg>')

    def rows(items: List[dict], age: bool = False) -> str:
        body = "".join(f'<tr><td style="color:{SEV_COLOR.get(r["severity"], "#333")}">{e(r["severity"])}</td><td><code>{e(r["file_path"])}:{e(str(r["line"]))}</code></td>'
                       f'<td>{e(r["rule_id"])}</td>' + (f'<td>{_days_since(r["first_seen"], s["at"])} d</td>' if age else "") + f'<td>{e(r["message"])}</td></tr>'
                       for r in items[:top])
        extra = f"<p>... and {len(items) - top} more.</p>" if len(items) > top else ""
        return f'<table><tr><th>Severity</th><th>Where</th><th>Rule</th>{"<th>Open</th>" if age else ""}<th>What</th></tr>{body}</table>{extra}'

    sections = []
    if result["first_run"]:
        order = {"error": 0, "warning": 1, "info": 2}
        first = sorted(result["open"].values(), key=lambda r: (order.get(r["severity"], 3), r["file_path"], r["line"]))
        sections.append(f"<p>First run: recorded as the starting point.</p><h2>Open findings ({len(first)})</h2>{rows(first)}" if first else "<p>First run: recorded as the starting point.</p>")
    else:
        for title, key, age in (("New since the previous run", "new", False), ("Resolved since the previous run", "resolved", False), ("Still open, oldest first", "persisting", True)):
            if result[key]:
                sections.append(f"<h2>{title} ({len(result[key])})</h2>{rows(result[key], age)}")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodeGhost monitor: {e(name)}</title><style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#222}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}}.card{{border:1px solid #ddd;border-radius:8px;padding:.6rem 1rem;min-width:120px}}
.card b{{font-size:1.6rem;display:block}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border-bottom:1px solid #eee;padding:4px 8px;text-align:left;vertical-align:top}}
</style></head><body><h1>CodeGhost monitor: {e(name)}</h1>
<p>Scanned {e(s['at'])} at commit <code>{e(s['commit'][:10])}</code></p>
<div class="cards"><div class="card"><b>{s['total']}</b>open</div><div class="card"><b style="color:{SEV_COLOR['error']}">{s['by_severity']['error']}</b>errors</div>
<div class="card"><b style="color:{SEV_COLOR['warning']}">{s['by_severity']['warning']}</b>warnings</div><div class="card"><b>{len(result['new'])}</b>new</div><div class="card"><b>{len(result['resolved'])}</b>resolved</div></div>
<h2>Trend</h2>{''.join(svg)}<p><span style="color:{SEV_COLOR['error']}">&#9632;</span> errors <span style="color:{SEV_COLOR['warning']}">&#9632;</span> warnings</p>
{''.join(sections)}</body></html>
"""


def run_monitor(target: str, state_path: Path, out_dir: Path, *, token: Optional[str] = None, ref: Optional[str] = None,
                min_severity: Optional[str] = None, record_state: bool = True, now: Optional[str] = None,
                log: Callable[[str], None] = lambda m: None) -> dict:
    state = load_state(state_path)
    scan = scan_findings(target, token=token, ref=ref, min_severity=min_severity, log=log)
    result = compare(state, scan, now)
    new_state = record(state, result)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "monitor.md").write_text(to_markdown(scan["name"], result, new_state["history"]), encoding="utf-8")
    (out_dir / "monitor.html").write_text(to_html(scan["name"], result, new_state["history"]), encoding="utf-8")
    (out_dir / "monitor.json").write_text(json.dumps({"snapshot": result["snapshot"], "new": result["new"], "resolved": result["resolved"],
                                                       "reopened": result.get("reopened", []),
                                                       "persisting": len(result["persisting"]), "first_run": result["first_run"],
                                                       "intelligence": result.get("intelligence", {})}, indent=1), encoding="utf-8")
    if record_state:
        save_state(state_path, new_state)
    return {"name": scan["name"], "result": result, "history": new_state["history"], "outputs": {k: str(out_dir / f) for k, f in
            (("markdown", "monitor.md"), ("html", "monitor.html"), ("json", "monitor.json"))}, "state": str(state_path) if record_state else ""}
