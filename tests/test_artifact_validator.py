"""Unit tests for breachtrace.artifact_validator."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from breachtrace.artifact_validator import (
    CORRELATION_COLUMNS,
    INVENTORY_COLUMNS,
    validate_artifact_file,
    validate_correlation_csv,
    validate_inventory_csv,
)
from breachtrace.csv_export import write_csv_records


def test_validate_artifact_file_success_and_failures(tmp_path: Path) -> None:
    payload = b"CONFIDENTIAL_TEST_DATA"
    sha = hashlib.sha256(payload).hexdigest()
    art = tmp_path / "doc.txt"
    art.write_bytes(payload)

    ok = validate_artifact_file(art, expected_sha256=sha, expected_size=len(payload))
    assert ok.valid is True
    assert ok.exists is True

    bad_hash = validate_artifact_file(art, expected_sha256="f" * 64, expected_size=len(payload))
    assert bad_hash.valid is False
    assert any("SHA-256 mismatch" in e for e in bad_hash.errors)

    bad_size = validate_artifact_file(art, expected_sha256=sha, expected_size=999)
    assert bad_size.valid is False
    assert any("Size mismatch" in e for e in bad_size.errors)

    missing = validate_artifact_file(tmp_path / "nope.txt")
    assert missing.valid is False
    assert missing.exists is False


def test_validate_correlation_csv_valid_and_invalid(tmp_path: Path) -> None:
    corr = tmp_path / "corr.csv"
    row = {col: "val" for col in CORRELATION_COLUMNS}
    row["finding_id"] = "F-001"
    write_csv_records(corr, CORRELATION_COLUMNS, [row])
    res = validate_correlation_csv(corr)
    assert res.valid is True
    assert res.row_count == 1

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("col_a,col_b\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required columns"):
        validate_correlation_csv(bad_csv)


def test_validate_inventory_csv_checks_exported_file(tmp_path: Path) -> None:
    payload = b"hive-bytes"
    exported = tmp_path / "SYSTEM"
    exported.write_bytes(payload)
    inv = tmp_path / "inventory.csv"
    write_csv_records(
        inv,
        INVENTORY_COLUMNS,
        [
            {
                "artifact_id": "ART-001",
                "source_evidence": "EVID-001",
                "original_path": "C:\\WINDOWS\\system32\\config\\SYSTEM",
                "export_path": "SYSTEM",
                "file_type": "Registry Hive",
                "file_size_bytes": str(len(payload)),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "tool_used": "icat",
                "significance": "USB and OS configuration",
            }
        ],
    )
    res = validate_inventory_csv(inv, base_dir=tmp_path)
    assert res.valid is True
    assert len(res.checked_artifacts) == 1
