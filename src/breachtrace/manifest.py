"""Evidence manifest loading, schema validation, and integrity verification."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from breachtrace.hashing import compute_file_hashes

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")

REQUIRED_MANIFEST_FIELDS = (
    "evidence_id",
    "dataset_name",
    "repository",
    "source_url",
    "image_filename",
    "image_format",
    "image_size_bytes",
    "sha256",
    "acquisition_date",
    "reference_hash_available",
    "integrity_status",
)


@dataclass
class ManifestValidationResult:
    """Outcome of validating an evidence manifest and optionally its files."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    verified_files: list[dict[str, Any]] = field(default_factory=list)


def load_manifest(manifest_path: Path | str) -> dict[str, Any] | list[dict[str, Any]]:
    """Load and parse a JSON evidence manifest."""
    path = Path(manifest_path)
    if not path.exists():
        raise FileNotFoundError(f"Manifest file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in manifest '{path}': {exc}") from exc

    if not isinstance(data, (dict, list)):
        raise ValueError("Manifest root must be a JSON object or array of objects")
    return data


def _extract_entries(data: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return data
    if "evidence_items" in data and isinstance(data["evidence_items"], list):
        return data["evidence_items"]
    return [data]


def _validate_single_entry(
    entry: Any,
    idx: int,
    seen_ids: set[str],
    evidence_dir: Path | None,
    verify_hashes: bool,
    result: ManifestValidationResult,
) -> None:
    if not isinstance(entry, dict):
        result.errors.append(f"Entry {idx} is not a JSON object")
        return

    for req in REQUIRED_MANIFEST_FIELDS:
        if req not in entry:
            result.errors.append(f"Entry {idx} missing required field: {req}")
        elif entry[req] in ("", None) and req != "md5":
            result.errors.append(f"Entry {idx} has empty required field: {req}")

    ev_id = entry.get("evidence_id")
    if isinstance(ev_id, str) and ev_id:
        if ev_id in seen_ids:
            result.errors.append(f"Duplicate evidence_id detected: {ev_id}")
        seen_ids.add(ev_id)

    size_val = entry.get("image_size_bytes")
    if size_val is not None and (not isinstance(size_val, int) or isinstance(size_val, bool) or size_val < 0):
        result.errors.append(f"Entry {ev_id or idx} invalid image_size_bytes: {size_val!r}")

    sha_val = entry.get("sha256")
    if isinstance(sha_val, str) and sha_val:
        if not SHA256_RE.match(sha_val):
            result.errors.append(f"Entry {ev_id or idx} invalid SHA-256 format: {sha_val}")

    md5_val = entry.get("md5")
    if isinstance(md5_val, str) and md5_val:
        if not MD5_RE.match(md5_val):
            result.errors.append(f"Entry {ev_id or idx} invalid MD5 format: {md5_val}")

    if evidence_dir is None:
        return

    fname = entry.get("image_filename")
    if not isinstance(fname, str) or not fname:
        return

    target = Path(entry["local_path"]) if entry.get("local_path") else (evidence_dir / fname)
    if not target.exists():
        result.errors.append(f"Missing evidence file for {ev_id or idx}: {target}")
        return

    actual_size = target.stat().st_size
    if isinstance(size_val, int) and actual_size != size_val:
        result.errors.append(
            f"Size mismatch for {ev_id or idx} ({fname}): expected {size_val}, got {actual_size}"
        )

    if verify_hashes and isinstance(sha_val, str) and SHA256_RE.match(sha_val):
        hashes = compute_file_hashes(target, algorithms=("sha256", "md5"))
        if hashes.sha256 != sha_val.lower():
            result.errors.append(
                f"SHA-256 mismatch for {ev_id or idx} ({fname}): expected {sha_val.lower()}, got {hashes.sha256}"
            )
        if isinstance(md5_val, str) and MD5_RE.match(md5_val) and hashes.md5 != md5_val.lower():
            result.errors.append(
                f"MD5 mismatch for {ev_id or idx} ({fname}): expected {md5_val.lower()}, got {hashes.md5}"
            )
        result.verified_files.append(
            {
                "evidence_id": ev_id,
                "path": str(target),
                "size_bytes": hashes.size_bytes,
                "sha256": hashes.sha256,
                "md5": hashes.md5,
            }
        )


def validate_manifest(
    manifest_data: dict[str, Any] | list[dict[str, Any]],
    evidence_dir: Path | str | None = None,
    verify_hashes: bool = True,
) -> ManifestValidationResult:
    """Validate manifest schema, IDs, hash formats, and optionally file hashes."""
    result = ManifestValidationResult(valid=True)
    entries = _extract_entries(manifest_data)
    if not entries:
        result.errors.append("Manifest contains no evidence entries")
        result.valid = False
        return result

    base = Path(evidence_dir) if evidence_dir is not None else None
    seen_ids: set[str] = set()
    for idx, entry in enumerate(entries):
        _validate_single_entry(entry, idx, seen_ids, base, verify_hashes, result)

    result.valid = len(result.errors) == 0
    return result


def export_manifest(data: dict[str, Any] | list[dict[str, Any]], output_path: Path | str) -> Path:
    """Write a formatted JSON manifest to disk."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return out
