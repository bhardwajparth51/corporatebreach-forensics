"""Shared UTF-8 CSV reading and writing utilities for BreachTrace."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable, Sequence


def read_csv_records(
    csv_path: Path | str,
    required_columns: Sequence[str] | None = None,
) -> tuple[list[str], list[dict[str, str]]]:
    """Read a CSV file into header names and a list of row dictionaries.

    Args:
        csv_path: Path to the CSV file.
        required_columns: Optional sequence of column names that must exist.

    Returns:
        Tuple of (fieldnames, rows).

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If the file is empty, malformed, or missing required columns.
    """
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"Expected CSV file, got directory: {path}")

    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"CSV file has no header row: {path}")
        fieldnames = [col.strip() for col in reader.fieldnames]
        if required_columns:
            missing = [col for col in required_columns if col not in fieldnames]
            if missing:
                raise ValueError(
                    f"CSV file '{path}' missing required columns: {', '.join(missing)}"
                )
        rows: list[dict[str, str]] = []
        for idx, raw_row in enumerate(reader, start=2):
            if None in raw_row:
                raise ValueError(
                    f"Malformed CSV row {idx} in '{path}': extra columns detected"
                )
            cleaned = {
                (k.strip() if k is not None else ""): (v.strip() if v is not None else "")
                for k, v in raw_row.items()
            }
            rows.append(cleaned)
    return fieldnames, rows


def write_csv_records(
    csv_path: Path | str,
    fieldnames: Sequence[str],
    rows: Iterable[dict[str, object]],
) -> Path:
    """Write a sequence of dictionaries to a UTF-8 CSV file.

    Args:
        csv_path: Destination CSV path.
        fieldnames: Ordered column headers.
        rows: Iterable of row mappings.

    Returns:
        The resolved destination Path.
    """
    path = Path(csv_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fieldnames), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else str(row.get(k))) for k in fieldnames})
    return path
