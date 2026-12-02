"""Read-only streaming cryptographic hashing utilities for forensic evidence."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer
SUPPORTED_ALGORITHMS = ("sha256", "md5")


@dataclass(frozen=True)
class FileHashResult:
    """Cryptographic hash and size metadata for a single file."""

    path: str
    size_bytes: int
    sha256: str | None = None
    md5: str | None = None


def compute_file_hashes(
    file_path: Path | str,
    algorithms: Sequence[str] = ("sha256", "md5"),
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> FileHashResult:
    """Compute one or more cryptographic hashes for a file using read-only streaming.

    Args:
        file_path: Path to the target file.
        algorithms: Sequence of hash algorithm names ('sha256', 'md5').
        chunk_size: Read buffer size in bytes.

    Returns:
        FileHashResult containing size and calculated hex digests.

    Raises:
        FileNotFoundError: If file_path does not exist.
        IsADirectoryError: If file_path is a directory.
        ValueError: If an unsupported algorithm or invalid chunk size is given.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    normalized_algos = [a.lower().strip() for a in algorithms]
    for algo in normalized_algos:
        if algo not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algo}")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Target file does not exist: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"Expected file, got directory: {path}")

    hashers = {algo: hashlib.new(algo) for algo in normalized_algos}
    total_bytes = 0

    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)

    return FileHashResult(
        path=str(path),
        size_bytes=total_bytes,
        sha256=hashers["sha256"].hexdigest() if "sha256" in hashers else None,
        md5=hashers["md5"].hexdigest() if "md5" in hashers else None,
    )


def compute_sha256(file_path: Path | str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file."""
    result = compute_file_hashes(file_path, algorithms=("sha256",), chunk_size=chunk_size)
    assert result.sha256 is not None
    return result.sha256


def compute_md5(file_path: Path | str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Compute lowercase hexadecimal MD5 digest of a file."""
    result = compute_file_hashes(file_path, algorithms=("md5",), chunk_size=chunk_size)
    assert result.md5 is not None
    return result.md5


def verify_file_hash(
    file_path: Path | str,
    expected_digest: str,
    algorithm: str = "sha256",
) -> tuple[bool, str]:
    """Verify a file against an expected cryptographic digest.

    Returns:
        Tuple of (matches, actual_digest).
    """
    algo = algorithm.lower().strip()
    expected_clean = expected_digest.lower().strip()
    result = compute_file_hashes(file_path, algorithms=(algo,))
    actual = getattr(result, algo)
    assert isinstance(actual, str)
    return (actual == expected_clean, actual)


def hash_directory(
    directory: Path | str,
    recursive: bool = True,
    algorithms: Sequence[str] = ("sha256", "md5"),
) -> tuple[list[FileHashResult], list[tuple[str, str]]]:
    """Hash all regular files within a directory without modifying any files.

    Returns:
        Tuple of (successful_results, errors_as_path_message_pairs).
    """
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected directory, got file: {root}")

    iterator: Iterable[Path] = root.rglob("*") if recursive else root.iterdir()
    results: list[FileHashResult] = []
    errors: list[tuple[str, str]] = []

    for entry in sorted(iterator):
        if not entry.is_file():
            continue
        try:
            results.append(compute_file_hashes(entry, algorithms=algorithms))
        except OSError as exc:
            errors.append((str(entry), str(exc)))
    return results, errors
