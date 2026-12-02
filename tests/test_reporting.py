"""Unit tests for breachtrace.reporting and CLI error handling."""

from __future__ import annotations

import json
from pathlib import Path

from breachtrace.cli import main
from breachtrace.reporting import (
    generate_csv_report,
    generate_json_report,
    generate_markdown_summary,
)
from breachtrace.timeline import TIMELINE_COLUMNS


def test_reporting_outputs_and_empty_input(tmp_path: Path) -> None:
    empty_md = tmp_path / "empty.md"
    empty_json = tmp_path / "empty.json"
    empty_csv = tmp_path / "empty.csv"

    generate_markdown_summary([], empty_md)
    generate_json_report([], empty_json)
    generate_csv_report([], empty_csv)

    assert "No timeline events recorded" in empty_md.read_text(encoding="utf-8")
    data = json.loads(empty_json.read_text(encoding="utf-8"))
    assert data["timeline_event_count"] == 0
    assert data["events"] == []
    assert empty_csv.read_text(encoding="utf-8").strip().startswith("event_id,")


def test_reporting_with_records(tmp_path: Path) -> None:
    row = {col: "" for col in TIMELINE_COLUMNS}
    row.update(
        {
            "event_id": "EVT-001",
            "timestamp_utc": "2004-08-27T14:00:00Z",
            "event_type": "FileCreated",
            "user": "Mr. Evil",
            "file_path": "C:\\Temp\\note.txt",
            "source_tool": "fls",
            "confidence": "Confirmed observation",
        }
    )
    md_out = tmp_path / "summary.md"
    json_out = tmp_path / "summary.json"
    generate_markdown_summary([row], md_out, manifest={"evidence_id": "EVID-001", "dataset_name": "CFReDS", "image_filename": "img.E01", "sha256": "a" * 64, "integrity_status": "Verified"})
    generate_json_report([row], json_out)

    assert "EVT-001" in md_out.read_text(encoding="utf-8")
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["timeline_event_count"] == 1
    assert parsed["confidence_breakdown"]["Confirmed observation"] == 1


def test_cli_missing_source_file_returns_nonzero(tmp_path: Path) -> None:
    exit_code = main(["hash", "--file", str(tmp_path / "nonexistent.dd")])
    assert exit_code == 2

    exit_code_tl = main(["timeline", "--input", str(tmp_path / "missing.csv")])
    assert exit_code_tl == 2
