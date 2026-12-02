"""Forensic timeline loading, timestamp normalization, sorting, and export."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from breachtrace.csv_export import read_csv_records, write_csv_records

TIMELINE_COLUMNS = (
    "event_id",
    "timestamp_original",
    "timestamp_utc",
    "timestamp_display",
    "timezone",
    "event_type",
    "user",
    "artifact",
    "file_path",
    "source_tool",
    "source_location",
    "observation",
    "interpretation",
    "confidence",
    "limitations",
)

_UNKNOWN_TZ_VALUES = {"", "UNKNOWN", "UNSPECIFIED", "N/A", "NONE"}
_NAIVE_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
)
_OFFSET_RE = re.compile(r"^(?:UTC|GMT)?([+-])(\d{2}):?(\d{2})$", re.IGNORECASE)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class NormalizedTimestamp:
    """Result of parsing and optionally normalizing a forensic timestamp."""

    original: str
    utc_iso: str
    timezone_label: str
    parsed_utc: datetime | None
    uncertain: bool


@dataclass
class TimelineAnalysisResult:
    """Normalized timeline records along with detected duplicates and warnings."""

    events: list[dict[str, str]] = field(default_factory=list)
    duplicates: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _resolve_timezone(tz_name: str | None) -> timezone | ZoneInfo | None:
    if tz_name is None:
        return None
    cleaned = tz_name.strip()
    if cleaned.upper() in _UNKNOWN_TZ_VALUES:
        return None
    if cleaned.upper() in {"UTC", "Z", "GMT"}:
        return timezone.utc
    match = _OFFSET_RE.match(cleaned)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 23 or minutes > 59:
            raise ValueError(f"Invalid timezone offset: {tz_name}")
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown timezone identifier: {tz_name}") from exc


def filetime_to_utc(filetime_ticks: int) -> datetime:
    """Convert a 64-bit Windows FILETIME (100ns intervals since 1601-01-01) to UTC."""
    if filetime_ticks < 0:
        raise ValueError("Windows FILETIME cannot be negative")
    return _FILETIME_EPOCH + timedelta(microseconds=filetime_ticks // 10)


def parse_timestamp(value: str, tz_name: str | None = None) -> NormalizedTimestamp:
    """Parse an explicitly formatted timestamp string without guessing unknown formats.

    Supported formats:
      - ISO-8601 with explicit offset or 'Z' (e.g., 2004-08-27T14:32:10Z)
      - Naive ISO / slash timestamps paired with an explicit known timezone
      - Explicitly prefixed FILETIME:<int> or UNIX:<float>
    """
    raw = value.strip()
    if not raw:
        return NormalizedTimestamp(
            original="",
            utc_iso="",
            timezone_label=(tz_name or "UNKNOWN").strip() or "UNKNOWN",
            parsed_utc=None,
            uncertain=True,
        )

    if raw.upper().startswith("FILETIME:"):
        ticks_str = raw.split(":", 1)[1].strip()
        if not ticks_str.isdigit():
            raise ValueError(f"Invalid FILETIME value: {value}")
        dt_utc = filetime_to_utc(int(ticks_str))
        return NormalizedTimestamp(
            original=raw,
            utc_iso=dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            timezone_label="UTC",
            parsed_utc=dt_utc,
            uncertain=False,
        )

    if raw.upper().startswith("UNIX:"):
        epoch_str = raw.split(":", 1)[1].strip()
        try:
            dt_utc = datetime.fromtimestamp(float(epoch_str), tz=timezone.utc)
        except (ValueError, OSError) as exc:
            raise ValueError(f"Invalid UNIX timestamp value: {value}") from exc
        return NormalizedTimestamp(
            original=raw,
            utc_iso=dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            timezone_label="UTC",
            parsed_utc=dt_utc,
            uncertain=False,
        )

    # Handle explicit timezone-aware ISO-8601 first
    iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt_iso = datetime.fromisoformat(iso_candidate)
        if dt_iso.tzinfo is not None:
            dt_utc = dt_iso.astimezone(timezone.utc)
            return NormalizedTimestamp(
                original=raw,
                utc_iso=dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                timezone_label=tz_name.strip() if tz_name and tz_name.strip() else "UTC",
                parsed_utc=dt_utc,
                uncertain=False,
            )
    except ValueError:
        pass

    # Try naive explicit formats paired with explicit timezone
    parsed_naive: datetime | None = None
    for fmt in _NAIVE_FORMATS:
        try:
            parsed_naive = datetime.strptime(raw, fmt)
            break
        except ValueError:
            continue

    if parsed_naive is None:
        raise ValueError(f"Unsupported or invalid timestamp format: {value!r}")

    tz_obj = _resolve_timezone(tz_name)
    if tz_obj is None:
        # Preserve original timestamp; do not fabricate UTC conversion when timezone is unknown
        return NormalizedTimestamp(
            original=raw,
            utc_iso="",
            timezone_label="UNKNOWN",
            parsed_utc=None,
            uncertain=True,
        )

    dt_aware = parsed_naive.replace(tzinfo=tz_obj)
    dt_utc = dt_aware.astimezone(timezone.utc)
    return NormalizedTimestamp(
        original=raw,
        utc_iso=dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        timezone_label=tz_name.strip() if tz_name else "UTC",
        parsed_utc=dt_utc,
        uncertain=False,
    )


def load_timeline_csv(csv_path: Path | str) -> list[dict[str, str]]:
    """Load a timeline CSV and enforce the required forensic schema."""
    _, rows = read_csv_records(csv_path, required_columns=TIMELINE_COLUMNS)
    return rows


def detect_duplicate_events(events: list[dict[str, str]]) -> list[tuple[str, str]]:
    """Identify duplicate events sharing identical timestamp, event_type, artifact, and path."""
    seen: dict[tuple[str, str, str, str], str] = {}
    duplicates: list[tuple[str, str]] = []
    for row in events:
        key = (
            row.get("timestamp_utc") or row.get("timestamp_original", ""),
            row.get("event_type", ""),
            row.get("artifact", ""),
            row.get("file_path", ""),
        )
        ev_id = row.get("event_id", "")
        if key in seen:
            duplicates.append((seen[key], ev_id))
        else:
            seen[key] = ev_id
    return duplicates


def normalize_and_sort_timeline(events: list[dict[str, str]]) -> TimelineAnalysisResult:
    """Normalize timestamps where timezone is known and sort chronologically."""
    result = TimelineAnalysisResult()
    sortable: list[tuple[int, datetime, str, dict[str, str]]] = []

    for idx, row in enumerate(events):
        normalized_row = {col: row.get(col, "") for col in TIMELINE_COLUMNS}
        ev_id = normalized_row["event_id"] or f"ROW-{idx + 1}"
        orig = normalized_row["timestamp_original"]
        tz_label = normalized_row["timezone"]

        if not orig and not normalized_row["timestamp_utc"]:
            result.warnings.append(f"Event {ev_id} has missing timestamp; placed at end")
            sortable.append((1, datetime.max.replace(tzinfo=timezone.utc), ev_id, normalized_row))
            continue

        # Prefer explicit timestamp_utc if valid; otherwise normalize timestamp_original
        parsed_dt: datetime | None = None
        source_val = normalized_row["timestamp_utc"] or orig
        tz_to_use = "UTC" if normalized_row["timestamp_utc"] else tz_label

        norm = parse_timestamp(source_val, tz_name=tz_to_use)
        if norm.parsed_utc is not None:
            parsed_dt = norm.parsed_utc
            normalized_row["timestamp_utc"] = norm.utc_iso
            if not normalized_row["timestamp_display"]:
                normalized_row["timestamp_display"] = norm.utc_iso
        else:
            result.warnings.append(
                f"Event {ev_id} has unknown timezone ('{tz_label}'); UTC left blank"
            )

        if parsed_dt is None:
            sortable.append((1, datetime.max.replace(tzinfo=timezone.utc), ev_id, normalized_row))
        else:
            sortable.append((0, parsed_dt, ev_id, normalized_row))

    sortable.sort(key=lambda item: (item[0], item[1], item[2]))
    result.events = [item[3] for item in sortable]
    result.duplicates = detect_duplicate_events(result.events)
    return result


def export_timeline_json(
    analysis: TimelineAnalysisResult,
    output_path: Path | str,
) -> Path:
    """Write normalized timeline events and metadata to JSON."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "event_count": len(analysis.events),
        "duplicate_pairs": [
            {"first_event_id": a, "duplicate_event_id": b} for a, b in analysis.duplicates
        ],
        "warnings": analysis.warnings,
        "events": analysis.events,
    }
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out


def export_timeline_csv(events: list[dict[str, str]], output_path: Path | str) -> Path:
    """Write normalized timeline events to CSV using the canonical column order."""
    return write_csv_records(output_path, TIMELINE_COLUMNS, events)
