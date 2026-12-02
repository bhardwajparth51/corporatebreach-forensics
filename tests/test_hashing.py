"""Unit tests for breachtrace.hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from breachtrace.hashing import (
    compute_file_hashes,
    compute_md5,
    compute_sha256,
    hash_directory,
    verify_file_hash,
)


def test_known_sha256_vector_abc(tmp_path: Path) -> None:
    target = tmp_path / "abc.txt"
    target.write_bytes(b"abc")
    expected_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    expected_md5 = "900150983cd24fb0d6963f7d28e17f72"
    res = compute_file_hashes(target)
    assert res.size_bytes == 3
    assert res.sha256 == expected_sha256
    assert res.md5 == expected_md5


def test_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert compute_sha256(empty) == hashlib.sha256(b"").hexdigest()
    assert compute_md5(empty) == hashlib.md5(b"").hexdigest()


def test_large_chunked_file(tmp_path: Path) -> None:
    large = tmp_path / "large.bin"
    payload = b"FORENSIC" * 300_000  # ~2.4 MB (> 1 MiB default chunk)
    large.write_bytes(payload)
    res = compute_file_hashes(large, chunk_size=65536)
    assert res.size_bytes == len(payload)
    assert res.sha256 == hashlib.sha256(payload).hexdigest()
    assert res.md5 == hashlib.md5(payload).hexdigest()


def test_verify_file_hash_match_and_mismatch(tmp_path: Path) -> None:
    sample = tmp_path / "sample.dat"
    sample.write_bytes(b"evidence-integrity")
    digest = compute_sha256(sample)
    matched, actual = verify_file_hash(sample, digest.upper(), algorithm="sha256")
    assert matched is True
    assert actual == digest

    mismatched, _ = verify_file_hash(sample, "0" * 64, algorithm="sha256")
    assert mismatched is False


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        compute_sha256(tmp_path / "missing.dd")


def test_directory_instead_of_file_raises(tmp_path: Path) -> None:
    with pytest.raises(IsADirectoryError):
        compute_file_hashes(tmp_path)


def test_hash_directory_handles_os_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ok_file = tmp_path / "a.txt"
    bad_file = tmp_path / "b.txt"
    ok_file.write_text("ok", encoding="utf-8")
    bad_file.write_text("locked", encoding="utf-8")

    real_compute = compute_file_hashes

    def flaky_compute(path: Path | str, algorithms: tuple[str, ...] = ("sha256", "md5")) -> object:
        if Path(path).name == "b.txt":
            raise PermissionError("Access denied")
        return real_compute(path, algorithms=algorithms)

    monkeypatch.setattr("breachtrace.hashing.compute_file_hashes", flaky_compute)
    results, errors = hash_directory(tmp_path)
    assert len(results) == 1
    assert len(errors) == 1
    assert "Access denied" in errors[0][1]
