"""All-file-type reading, classification, polyglot function extraction, and error detection."""

from codeghost_core.analysis.universal_scanner import (
    ALL_SCANNED_EXTENSIONS,
    FileErrorRecord,
    FileInventoryRecord,
    RepoScanReport,
    classify_file_type,
    detect_file_errors,
    extract_polyglot_functions,
    scan_repository_all_files,
)

__all__ = [
    "ALL_SCANNED_EXTENSIONS",
    "FileErrorRecord",
    "FileInventoryRecord",
    "RepoScanReport",
    "classify_file_type",
    "detect_file_errors",
    "extract_polyglot_functions",
    "scan_repository_all_files",
]
