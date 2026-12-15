"""pre-commit entry point: scan only the files being committed and block the commit on error-level findings.

Reports only, never edits a file. Respects .codeghost.yml and the baseline of the repository it runs in.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from codeghost_core.config import CONFIG_NAMES, DEFAULT_BASELINE


def main(argv: Optional[List[str]] = None) -> int:
    files = [a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("-")]
    root = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="codeghost_hook_") as tmp:
        work = Path(tmp) / "staged"
        copied = 0
        for rel in files:
            src = root / rel
            if src.is_file():
                dest = work / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
                copied += 1
        if not copied:
            return 0
        for name in (*CONFIG_NAMES, DEFAULT_BASELINE):
            if (root / name).is_file():
                shutil.copy2(root / name, work / name)
        from codeghost_core.pipeline import PipelineError, run_fix
        try:
            run = run_fix(str(work), str(Path(tmp) / "out"), scan_only=True, write_tree=False, use_model=False)
        except PipelineError as exc:
            print(f"codeghost: {exc}", file=sys.stderr)
            return 1
        rows = json.loads((Path(tmp) / "out" / "findings.json").read_text(encoding="utf-8"))
        rows = rows["findings"] if isinstance(rows, dict) else rows
    errors = [r for r in rows if r.get("severity") == "error"]
    for r in errors:
        print(f"{r['file_path']}:{r['line']}: {r['rule_id']}: {r['message']}")
    if errors:
        print(f"\ncodeghost: {len(errors)} error-level finding(s) in the files you are committing. "
              f"Fix them (`codeghost fix .`), suppress with `# codeghost:ignore` or .codeghost.yml, or commit with --no-verify.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
