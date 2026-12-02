"""Reporting utilities producing JSON, CSV, and Markdown forensic summaries."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from breachtrace.csv_export import write_csv_records
from breachtrace.timeline import TIMELINE_COLUMNS


def generate_json_report(
    events: list[dict[str, str]],
    output_path: Path | str,
    manifest: dict[str, Any] | None = None,
    correlations: list[dict[str, str]] | None = None,
) -> Path:
    """Write a structured forensic analysis summary in JSON format."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    conf_counts = Counter(e.get("confidence", "Unspecified") or "Unspecified" for e in events)
    type_counts = Counter(e.get("event_type", "Unspecified") or "Unspecified" for e in events)
    payload: dict[str, Any] = {
        "evidence_id": manifest.get("evidence_id") if isinstance(manifest, dict) else None,
        "dataset_name": manifest.get("dataset_name") if isinstance(manifest, dict) else None,
        "timeline_event_count": len(events),
        "correlation_finding_count": len(correlations) if correlations else 0,
        "event_types": dict(sorted(type_counts.items())),
        "confidence_breakdown": dict(sorted(conf_counts.items())),
        "events": events,
    }
    if correlations is not None:
        payload["correlations"] = correlations
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out


def generate_csv_report(events: list[dict[str, str]], output_path: Path | str) -> Path:
    """Write normalized timeline events to CSV."""
    return write_csv_records(output_path, TIMELINE_COLUMNS, events)


def generate_markdown_summary(
    events: list[dict[str, str]],
    output_path: Path | str,
    manifest: dict[str, Any] | None = None,
    correlations: list[dict[str, str]] | None = None,
) -> Path:
    """Generate a concise Markdown forensic summary from actual verified records."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = ["# BreachTrace Forensic Summary", ""]
    if isinstance(manifest, dict) and manifest:
        lines.extend(
            [
                "## Evidence Identification",
                "",
                f"- **Evidence ID:** `{manifest.get('evidence_id', 'N/A')}`",
                f"- **Dataset:** {manifest.get('dataset_name', 'N/A')}",
                f"- **Image Filename:** `{manifest.get('image_filename', 'N/A')}`",
                f"- **SHA-256:** `{manifest.get('sha256', 'N/A')}`",
                f"- **Integrity Status:** {manifest.get('integrity_status', 'N/A')}",
                "",
            ]
        )

    lines.extend([f"## Timeline Events ({len(events)})", ""])
    if not events:
        lines.append("_No timeline events recorded in input dataset._")
    else:
        lines.append(
            "| Event ID | Timestamp (UTC) | Event Type | User | Artifact / Path | Source Tool | Confidence |"
        )
        lines.append("|---|---|---|---|---|---|---|")
        for ev in events:
            ts = ev.get("timestamp_utc") or ev.get("timestamp_original") or "N/A"
            lines.append(
                f"| {ev.get('event_id', '')} | {ts} | {ev.get('event_type', '')} | "
                f"{ev.get('user', '')} | `{ev.get('file_path') or ev.get('artifact', '')}` | "
                f"{ev.get('source_tool', '')} | {ev.get('confidence', '')} |"
            )
    lines.append("")

    if correlations is not None:
        lines.extend([f"## Correlated Findings ({len(correlations)})", ""])
        if not correlations:
            lines.append("_No correlated findings recorded._")
        else:
            lines.append("| Finding ID | Hypothesis | Artifact | Source Tool | Confidence | Observation |")
            lines.append("|---|---|---|---|---|---|")
            for row in correlations:
                lines.append(
                    f"| {row.get('finding_id', '')} | {row.get('hypothesis', '')} | "
                    f"{row.get('artifact_type', '')} | {row.get('source_tool', '')} | "
                    f"{row.get('confidence', '')} | {row.get('observation', '')} |"
                )
        lines.append("")

    out.write_text("\n".join(lines), encoding="utf-8")
    return out
