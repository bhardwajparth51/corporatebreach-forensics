"""Unit tests for breachtrace.manifest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from breachtrace.manifest import export_manifest, load_manifest, validate_manifest


def _make_valid_entry(filename: str, content: bytes) -> dict[str, object]:
    return {
        "evidence_id": "EVID-001",
        "dataset_name": "Test Forensic Dataset",
        "repository": "NIST CFReDS",
        "source_url": "https://cfreds.nist.gov/",
        "image_filename": filename,
        "image_format": "EWF",
        "image_size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "md5": hashlib.md5(content).hexdigest(),
        "acquisition_date": "2026-12-02T16:00:00Z",
        "reference_hash_available": True,
        "integrity_status": "Verified",
    }


def test_valid_manifest_and_file_verification(tmp_path: Path) -> None:
    payload = b"EWF-TEST-IMAGE"
    img = tmp_path / "test.E01"
    img.write_bytes(payload)
    manifest_file = tmp_path / "manifest.json"
    export_manifest(_make_valid_entry("test.E01", payload), manifest_file)

    loaded = load_manifest(manifest_file)
    res = validate_manifest(loaded, evidence_dir=tmp_path, verify_hashes=True)
    assert res.valid is True
    assert res.errors == []
    assert len(res.verified_files) == 1


def test_missing_required_field(tmp_path: Path) -> None:
    entry = _make_valid_entry("test.E01", b"abc")
    del entry["sha256"]
    res = validate_manifest(entry, verify_hashes=False)
    assert res.valid is False
    assert any("sha256" in err for err in res.errors)


def test_invalid_hash_format() -> None:
    entry = _make_valid_entry("test.E01", b"abc")
    entry["sha256"] = "not-a-valid-sha256"
    entry["md5"] = "1234"
    res = validate_manifest(entry, verify_hashes=False)
    assert res.valid is False
    assert any("invalid SHA-256" in err for err in res.errors)
    assert any("invalid MD5" in err for err in res.errors)


def test_duplicate_evidence_id() -> None:
    e1 = _make_valid_entry("a.E01", b"a")
    e2 = _make_valid_entry("b.E01", b"b")
    res = validate_manifest([e1, e2], verify_hashes=False)
    assert res.valid is False
    assert any("Duplicate evidence_id" in err for err in res.errors)


def test_missing_source_file(tmp_path: Path) -> None:
    entry = _make_valid_entry("missing.E01", b"abc")
    res = validate_manifest(entry, evidence_dir=tmp_path, verify_hashes=True)
    assert res.valid is False
    assert any("Missing evidence file" in err for err in res.errors)


def test_invalid_json_raises(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{invalid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_manifest(bad)
