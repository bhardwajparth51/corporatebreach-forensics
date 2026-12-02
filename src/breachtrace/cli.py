"""Command-line interface for BreachTrace Analyzer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from breachtrace.artifact_validator import (
    summarize_validation,
    validate_correlation_csv,
    validate_inventory_csv,
)
from breachtrace.csv_export import read_csv_records
from breachtrace.hashing import compute_file_hashes, hash_directory, verify_file_hash
from breachtrace.manifest import load_manifest, validate_manifest
from breachtrace.reporting import (
    generate_csv_report,
    generate_json_report,
    generate_markdown_summary,
)
from breachtrace.timeline import (
    export_timeline_csv,
    export_timeline_json,
    load_timeline_csv,
    normalize_and_sort_timeline,
)


def _cmd_hash(args: argparse.Namespace) -> int:
    algos = ("sha256", "md5") if args.algo == "both" else (args.algo,)
    if args.file:
        if args.verify:
            check_algo = "md5" if args.algo == "md5" else "sha256"
            matches, actual = verify_file_hash(args.file, args.verify, algorithm=check_algo)
            print(json.dumps({"file": args.file, "algorithm": check_algo, "expected": args.verify.lower(), "actual": actual, "match": matches}, indent=2))
            return 0 if matches else 1
        res = compute_file_hashes(args.file, algorithms=algos)
        print(json.dumps(res.__dict__, indent=2))
        return 0
    if args.dir:
        results, errors = hash_directory(args.dir, recursive=not args.no_recursive, algorithms=algos)
        payload = {
            "count": len(results),
            "files": [r.__dict__ for r in results],
            "errors": [{"path": p, "error": e} for p, e in errors],
        }
        print(json.dumps(payload, indent=2))
        return 1 if errors else 0
    print("Error: either --file or --dir must be provided", file=sys.stderr)
    return 2


def _cmd_verify(args: argparse.Namespace) -> int:
    data = load_manifest(args.manifest)
    evidence_dir: Path | None = None
    if args.evidence_dir:
        evidence_dir = Path(args.evidence_dir)
    elif not args.schema_only:
        manifest_path = Path(args.manifest).resolve()
        candidate = manifest_path.parent.parent / "original"
        if candidate.exists():
            evidence_dir = candidate
    result = validate_manifest(data, evidence_dir=evidence_dir, verify_hashes=not args.schema_only)
    print(json.dumps({
        "valid": result.valid,
        "errors": result.errors,
        "warnings": result.warnings,
        "verified_files": result.verified_files,
    }, indent=2))
    return 0 if result.valid else 1


def _cmd_timeline(args: argparse.Namespace) -> int:
    events = load_timeline_csv(args.input)
    analysis = normalize_and_sort_timeline(events)
    if args.output:
        out_path = Path(args.output)
        if out_path.suffix.lower() == ".csv":
            export_timeline_csv(analysis.events, out_path)
        else:
            export_timeline_json(analysis, out_path)
    else:
        print(json.dumps({
            "event_count": len(analysis.events),
            "duplicate_pairs": analysis.duplicates,
            "warnings": analysis.warnings,
        }, indent=2))
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    if args.kind == "inventory":
        res = validate_inventory_csv(args.input, base_dir=args.base_dir, check_files=not args.no_file_check)
    else:
        res = validate_correlation_csv(args.input)
    print(json.dumps(summarize_validation(res), indent=2))
    return 0 if res.valid else 1


def _cmd_report(args: argparse.Namespace) -> int:
    events = load_timeline_csv(args.input)
    analysis = normalize_and_sort_timeline(events)
    manifest_data = load_manifest(args.manifest) if args.manifest else None
    manifest_dict = manifest_data[0] if isinstance(manifest_data, list) and manifest_data else (
        manifest_data if isinstance(manifest_data, dict) else None
    )
    correlations = None
    if args.correlations:
        _, correlations = read_csv_records(args.correlations)

    out_path = Path(args.output)
    fmt = args.format
    if fmt == "auto":
        ext = out_path.suffix.lower()
        fmt = "json" if ext == ".json" else ("csv" if ext == ".csv" else "md")

    if fmt == "json":
        generate_json_report(analysis.events, out_path, manifest=manifest_dict, correlations=correlations)
    elif fmt == "csv":
        generate_csv_report(analysis.events, out_path)
    else:
        generate_markdown_summary(analysis.events, out_path, manifest=manifest_dict, correlations=correlations)
    print(f"Report written to {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the BreachTrace CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="breachtrace",
        description="BreachTrace Analyzer: Forensic hash, manifest, timeline, and validation CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("hash", help="Compute or verify file/directory hashes")
    p_hash.add_argument("--file", help="Path to a single file to hash")
    p_hash.add_argument("--dir", help="Path to a directory to hash")
    p_hash.add_argument("--algo", choices=["sha256", "md5", "both"], default="both")
    p_hash.add_argument("--verify", help="Expected digest to verify against --file")
    p_hash.add_argument("--no-recursive", action="store_true")
    p_hash.set_defaults(func=_cmd_hash)

    p_verify = sub.add_parser("verify", help="Validate evidence manifest and image integrity")
    p_verify.add_argument("--manifest", required=True, help="Path to evidence_manifest.json")
    p_verify.add_argument("--evidence-dir", help="Directory containing original evidence files")
    p_verify.add_argument("--schema-only", action="store_true", help="Skip file existence/hash checks")
    p_verify.set_defaults(func=_cmd_verify)

    p_tl = sub.add_parser("timeline", help="Normalize, sort, and export timeline CSV")
    p_tl.add_argument("--input", required=True, help="Path to input timeline CSV")
    p_tl.add_argument("--output", help="Output JSON or CSV path")
    p_tl.set_defaults(func=_cmd_timeline)

    p_val = sub.add_parser("validate", help="Validate evidence correlation or inventory CSV")
    p_val.add_argument("--input", required=True, help="Path to CSV file")
    p_val.add_argument("--kind", choices=["correlation", "inventory"], default="correlation")
    p_val.add_argument("--base-dir", help="Base directory for resolving relative export paths")
    p_val.add_argument("--no-file-check", action="store_true")
    p_val.set_defaults(func=_cmd_validate)

    p_rep = sub.add_parser("report", help="Generate Markdown, JSON, or CSV investigation summary")
    p_rep.add_argument("--input", required=True, help="Path to timeline CSV")
    p_rep.add_argument("--output", required=True, help="Destination report path")
    p_rep.add_argument("--manifest", help="Optional path to evidence_manifest.json")
    p_rep.add_argument("--correlations", help="Optional path to evidence_correlation.csv")
    p_rep.add_argument("--format", choices=["auto", "md", "json", "csv"], default="auto")
    p_rep.set_defaults(func=_cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError, ValueError, PermissionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"I/O Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
