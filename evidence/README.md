# Evidence Directory

This directory preserves forensic evidence metadata, chain-of-custody records, verification manifests, extracted artifacts, examination logs, and genuine screenshots.

## Subdirectories

- `original/` — Read-only acquired forensic disk image segments (excluded from Git via `.gitignore` due to size).
- `working/` — Working copies or verification metadata (never modify `original/`).
- `manifests/` — Cryptographic manifest (`evidence_manifest.json`).
- `extracted_artifacts/` — Selectively extracted forensic artifacts (excluded from Git where binary/large; tracked by inventory and hash records).
- `screenshots/` — Genuine examination screenshots and screenshot checklist.
- `logs/` — Tool execution logs (`acquisition.log`, `ftk_imager_examination.md`, `autopsy_examination.md`, `python_test_results.txt`).
