"""Export a finished scan as SARIF 2.1.0 (GitHub code scanning, VS Code, most CI tools) or as a readable Markdown report."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, List

LEVEL = {"error": "error", "warning": "warning"}


def to_sarif(scan: Dict) -> Dict:
    errors: List[Dict] = scan.get("file_errors") or []
    rules: Dict[str, Dict] = {}
    results = []
    for e in errors:
        rid = e["rule_id"]
        rules.setdefault(rid, {
            "id": rid, "name": rid.title().replace("_", ""),
            "shortDescription": {"text": e["message"][:120]},
            "properties": {"category": e.get("category", "")},
            "defaultConfiguration": {"level": LEVEL.get(e["severity"], "note")},
        })
        results.append({
            "ruleId": rid,
            "level": LEVEL.get(e["severity"], "note"),
            "message": {"text": e["message"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": e["file_path"], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, int(e.get("line") or 1)), "startColumn": max(1, int(e.get("column") or 1)),
                           **({"snippet": {"text": e["snippet"]}} if e.get("snippet") else {})},
            }}],
        })
    run = {
        "tool": {"driver": {"name": "CodeGhost", "version": "2.0", "informationUri": "https://github.com/granjith1126-art/codeghost",
                            "rules": list(rules.values())}},
        "results": results,
    }
    if scan.get("repo_url") and scan.get("head_sha"):
        run["versionControlProvenance"] = [{"repositoryUri": scan["repo_url"], "revisionId": scan["head_sha"]}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def to_markdown(scan: Dict, limit_per_file: int = 15, max_files: int = 40) -> str:
    errors: List[Dict] = scan.get("file_errors") or []
    sev = Counter(e["severity"] for e in errors)
    cat = Counter(e.get("category", "other") for e in errors)
    rule = Counter(e["rule_id"] for e in errors)
    by_file: Dict[str, List[Dict]] = defaultdict(list)
    for e in errors:
        by_file[e["file_path"]].append(e)
    heal = scan.get("heal") or {}
    out = [f"# CodeGhost report: {scan.get('name', '')}", ""]
    if scan.get("head_sha"):
        out.append(f"Commit `{scan['head_sha'][:10]}`, {scan.get('summary', {}).get('total_files_scanned', 0)} files read.")
        out.append("")
    out += ["## Summary", "", "| | |", "|---|---|",
            f"| Errors | {sev.get('error', 0)} |", f"| Warnings | {sev.get('warning', 0)} |",
            f"| Files with findings | {len(by_file)} |"]
    if heal.get("summary"):
        out.append(f"| Self-heal | {heal['summary']} |")
    out += ["", "## By category", ""] + [f"- {k}: {v}" for k, v in cat.most_common()]
    out += ["", "## Most common rules", ""] + [f"- `{k}`: {v}" for k, v in rule.most_common(15)]
    out += ["", "## Findings by file", ""]
    ranked = sorted(by_file.items(), key=lambda kv: (-sum(1 for x in kv[1] if x["severity"] == "error"), -len(kv[1]), kv[0]))
    for path, items in ranked[:max_files]:
        out.append(f"### `{path}` ({len(items)})")
        for e in sorted(items, key=lambda x: x["line"])[:limit_per_file]:
            out.append(f"- line {e['line']} **{e['severity']}** `{e['rule_id']}`: {e['message']}")
        if len(items) > limit_per_file:
            out.append(f"- ... {len(items) - limit_per_file} more")
        out.append("")
    if len(ranked) > max_files:
        out.append(f"... {len(ranked) - max_files} more files. Download the SARIF report for the complete list.")
    return "\n".join(out) + "\n"
