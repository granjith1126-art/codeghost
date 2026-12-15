"""Repository profile builder orchestrating M1 repository intelligence."""

from __future__ import annotations

import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List

from codeghost_core.analysis.codegraph import build_graph
from codeghost_core.analysis.universal_scanner import BINARY_EXTENSIONS, MAX_FILE_BYTES, SKIP_SCAN_DIRS, _is_vendored_or_minified
from codeghost_core.intelligence.detector import (
    detect_auth_boundaries,
    detect_entry_points,
    detect_frameworks,
    detect_infra_assets,
    infer_trust_boundaries,
    is_generated_or_excluded,
    resolve_language,
    support_tier_for,
)
from codeghost_core.intelligence.manifests import parse_manifest_dependencies
from codeghost_core.intelligence.models import (
    AuthBoundary,
    DependencySpec,
    EntryPoint,
    FrameworkSignal,
    InfraAsset,
    LanguageSummary,
    RepositoryProfile,
)


def build_repository_profile(repo: Path, *, max_files: int = 10000) -> RepositoryProfile:
    """Build a complete, read-only RepositoryProfile for ``repo``."""
    root = Path(repo).resolve()
    files_total = 0
    excluded_generated = 0
    lang_files: Counter = Counter()
    lang_lines: Counter = Counter()
    lang_samples: Dict[str, List[str]] = defaultdict(list)

    frameworks: List[FrameworkSignal] = []
    seen_fw: set = set()
    dependencies: List[DependencySpec] = []
    entry_points: List[EntryPoint] = []
    auth_boundaries: List[AuthBoundary] = []
    infra_assets: List[InfraAsset] = []
    file_texts: Dict[str, str] = {}

    for dirpath, dirs, filenames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_SCAN_DIRS)
        for name in sorted(filenames):
            if files_total >= max_files:
                break
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            try:
                rel = path.relative_to(root).as_posix()
                size = path.stat().st_size
            except (OSError, ValueError):
                continue

            files_total += 1
            ext = path.suffix.lower()
            if ext in BINARY_EXTENSIONS or size > MAX_FILE_BYTES:
                continue

            lang = resolve_language(rel)
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()

            if _is_vendored_or_minified(rel, lines) or is_generated_or_excluded(rel, lines):
                excluded_generated += 1
                continue

            lang_files[lang] += 1
            lang_lines[lang] += len(lines)
            if len(lang_samples[lang]) < 3:
                lang_samples[lang].append(rel)

            file_texts[rel] = text
            dependencies.extend(parse_manifest_dependencies(rel, text))

            for fw in detect_frameworks(rel, lang, text):
                if fw.framework not in seen_fw:
                    seen_fw.add(fw.framework)
                    frameworks.append(fw)

            entry_points.extend(detect_entry_points(rel, lang, text))
            auth_boundaries.extend(detect_auth_boundaries(rel, lang, text))
            infra_assets.extend(detect_infra_assets(rel, lang, text))

    graph = build_graph(root)
    trust_boundaries = infer_trust_boundaries(entry_points, file_texts, graph.file_edges)

    languages = [
        LanguageSummary(
            language=lang,
            files=cnt,
            lines=lang_lines[lang],
            support_tier=support_tier_for(lang),
            sample_files=tuple(lang_samples[lang]),
        )
        for lang, cnt in sorted(lang_files.items(), key=lambda x: (-x[1], x[0]))
    ]

    graph_summary = {
        "files_in_graph": len(graph.files),
        "functions_in_graph": len(graph.functions),
        "file_dependency_edges": sum(len(v) for v in graph.file_edges.values()),
        "call_edges": sum(len(v) for v in graph.call_edges.values()),
        "import_cycles": len(graph.cycles()),
    }

    return RepositoryProfile(
        repo_name=root.name,
        files_total=files_total,
        files_excluded_generated=excluded_generated,
        languages=languages,
        frameworks=frameworks,
        dependencies=dependencies,
        entry_points=entry_points,
        auth_boundaries=auth_boundaries,
        trust_boundaries=trust_boundaries,
        infra_assets=infra_assets,
        dependency_graph_summary=graph_summary,
    )
