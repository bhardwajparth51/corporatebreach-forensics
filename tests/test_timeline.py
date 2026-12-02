"""Unit tests for breachtrace.timeline."""

from __future__ import annotations

from pathlib import Path

import pytest

from breachtrace.timeline import (
    TIMELINE_COLUMNS,
    export_timeline_csv,
    load_timeline_csv,
    normalize_and_sort_timeline,
    parse_timestamp,
)


def _row(ev_id: str, orig: str, tz: str = "UTC", utc: str = "") -> dict[str, str]:
    base = {col: "" for col in TIMELINE_COLUMNS}
    base.update(
        {
            "event_id": ev_id,
            "timestamp_original": orig,
            "timestamp_utc": utc,
            "timezone": tz,
            "event_type": "FileModified",
            "artifact": "MFT",
            "file_path": f"C:\\Temp\\{ev_id}.txt",
            "source_tool": "SleuthKit",
            "confidence": "Confirmed observation",
        }
    )
    return base


def test_parse_utc_and_local_timezones() -> None:
    utc_norm = parse_timestamp("2004-08-27T14:00:00Z")
    assert utc_norm.utc_iso == "2004-08-27T14:00:00Z"
    assert utc_norm.uncertain is False

    local_norm = parse_timestamp("2004-08-27 19:30:00", tz_name="+05:30")
    assert local_norm.utc_iso == "2004-08-27T14:00:00Z"
    assert local_norm.uncertain is False


def test_parse_unknown_timezone_does_not_guess() -> None:
    norm = parse_timestamp("2004-08-27 14:00:00", tz_name="UNKNOWN")
    assert norm.original == "2004-08-27 14:00:00"
    assert norm.utc_iso == ""
    assert norm.parsed_utc is None
    assert norm.uncertain is True


def test_parse_invalid_timestamp_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported or invalid"):
        parse_timestamp("not-a-timestamp", tz_name="UTC")


def test_parse_filetime_and_unix() -> None:
    # 2004-08-27T00:00:00Z in FILETIME = 127380384000000000
    ft = parse_timestamp("FILETIME:127380384000000000")
    assert ft.utc_iso == "2004-08-27T00:00:00Z"
    ux = parse_timestamp("UNIX:1093564800")
    assert ux.utc_iso == "2004-08-27T00:00:00Z"


def test_chronological_sort_missing_and_duplicates() -> None:
    events = [
        _row("E3", "2004-08-27 15:00:00", "UTC"),
        _row("E_MISSING", "", "UTC"),
        _row("E1", "2004-08-27 13:00:00", "UTC"),
        _row("E2", "2004-08-27 14:00:00", "UTC"),
        _row("E2_DUP", "2004-08-27 14:00:00", "UTC"),
    ]
    # Make E2_DUP share file_path with E2 for duplicate check
    events[4]["file_path"] = events[3]["file_path"]

    res = normalize_and_sort_timeline(events)
    assert [e["event_id"] for e in res.events] == ["E1", "E2", "E2_DUP", "E3", "E_MISSING"]
    assert len(res.duplicates) == 1
    assert res.duplicates[0] == ("E2", "E2_DUP")
    assert any("missing timestamp" in w for w in res.warnings)


def test_empty_timeline_csv(tmp_path: Path) -> None:
    csv_file = tmp_path / "empty.csv"
    export_timeline_csv([], csv_file)
    loaded = load_timeline_csv(csv_file)
    assert loaded == []
    res = normalize_and_sort_timeline(loaded)
    assert res.events == []
    assert res.duplicates == []
