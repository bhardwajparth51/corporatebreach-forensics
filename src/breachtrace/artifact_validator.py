"""Validation utilities for extracted forensic artifacts, inventories, and correlation matrices."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from breachtrace.csv_export import read_csv_records
from breachtrace.hashing import compute_file_hashes

CORRELATION_COLUMNS = (
    "finding_id",
    "hypothesis",
    "artifact_id",
    "artifact_type",
    "source_tool",
    "source_path",
    "event_timestamp",
    "observation",
    "supporting_interpretation",
    "contradictory_evidence",
    "confidence",
    "limitations",
)

INVENTORY_COLUMNS = (
    "artifact_id",
    "source_evidence",
    "original_path",
    "export_path",
    "file_type",
    "file_size_bytes",
    "sha256",
    "tool_used",
    "significance",
)


@dataclass
class ArtifactCheckResult:
    """Result of verifying a single exported artifact file."""

    path: str
    exists: bool
    valid: bool
    actual_size: int | None = None
    actual_sha256: str | None = None
    errors: list[str] = field(default_factory=list)


@dataclass
class CsvValidationResult:
    """Validation outcome for a forensic correlation or inventory CSV."""

    valid: bool
    row_count: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked_artifacts: list[ArtifactCheckResult] = field(default_factory=list)


def validate_artifact_file(
    file_path: Path | str,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
) -> ArtifactCheckResult:
    """Verify an exported artifact file exists and matches expected size and SHA-256."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return ArtifactCheckResult(
            path=str(path),
            exists=False,
            valid=False,
            errors=[f"Artifact file missing: {path}"],
        )

    hashes = compute_file_hashes(path, algorithms=("sha256",))
    errors: list[str] = []

    if expected_size is not None and hashes.size_bytes != expected_size:
        errors.append(
            f"Size mismatch for '{path}': expected {expected_size}, got {hashes.size_bytes}"
        )

    if expected_sha256 is not None and hashes.sha256 != expected_sha256.lower().strip():
        errors.append(
            f"SHA-256 mismatch for '{path}': expected {expected_sha256.lower().strip()}, got {hashes.sha256}"
        )

    return ArtifactCheckResult(
        path=str(path),
        exists=True,
        valid=len(errors) == 0,
        actual_size=hashes.size_bytes,
        actual_sha256=hashes.sha256,
        errors=errors,
    )


def validate_correlation_csv(csv_path: Path | str) -> CsvValidationResult:
    """Validate structure and required fields of an evidence correlation CSV."""
    _, rows = read_csv_records(csv_path, required_columns=CORRELATION_COLUMNS)
    result = CsvValidationResult(valid=True, row_count=len(rows))
    seen_findings: set[str] = set()

    for idx, row in enumerate(rows, start=2):
        fid = row.get("finding_id", "")
        if not fid:
            result.errors.append(f"Row {idx}: missing finding_id")
        elif fid in seen_findings:
            result.warnings.append(f"Row {idx}: duplicate finding_id {fid}")
        seen_findings.add(fid)

        for req in ("hypothesis", "artifact_id", "source_tool", "source_path", "observation", "confidence"):
            if not row.get(req, ""):
                result.errors.append(f"Row {idx} ({fid or 'no-id'}): empty required field '{req}'")

    result.valid = len(result.errors) == 0
    return result


def validate_inventory_csv(
    csv_path: Path | str,
    base_dir: Path | str | None = None,
    check_files: bool = True,
) -> CsvValidationResult:
    """Validate an artifact inventory CSV and verify local exported files if present."""
    _, rows = read_csv_records(csv_path, required_columns=INVENTORY_COLUMNS)
    result = CsvValidationResult(valid=True, row_count=len(rows))
    root = Path(base_dir) if base_dir is not None else Path(csv_path).resolve().parent

    for idx, row in enumerate(rows, start=2):
        aid = row.get("artifact_id", "")
        if not aid:
            result.errors.append(f"Row {idx}: missing artifact_id")

        if not row.get("original_path", ""):
            result.errors.append(f"Row {idx} ({aid}): missing original_path")

        size_str = row.get("file_size_bytes", "")
        expected_size: int | None = None
        if size_str:
            try:
                expected_size = int(size_str)
            except ValueError:
                result.errors.append(f"Row {idx} ({aid}): invalid file_size_bytes {size_str!r}")
                continue

        export_rel = row.get("export_path", "")
        expected_sha = row.get("sha256", "") or None
        if check_files and export_rel and export_rel.upper() not in {"NOT_EXPORTED", "N/A"}:
            target = Path(export_rel) if Path(export_rel).is_absolute() else (root / export_rel)
            check = validate_artifact_file(target, expected_sha256=expected_sha, expected_size=expected_size)
            result.checked_artifacts.append(check)
            if not check.valid:
                result.errors.extend(f"Row {idx} ({aid}): {err}" for err in check.errors)

    result.valid = len(result.errors) == 0
    return result


def summarize_validation(result: CsvValidationResult) -> dict[str, Any]:
    """Convert CsvValidationResult to a JSON-serializable summary dict."""
    return {
        "valid": result.valid,
        "row_count": result.row_count,
        "error_count": len(result.errors),
        "warning_count": len(result.warnings),
        "errors": result.errors,
        "warnings": result.warnings,
        "checked_artifacts_count": len(result.checked_artifacts),
    }
