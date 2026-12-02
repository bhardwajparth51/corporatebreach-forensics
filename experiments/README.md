# Experiments & Forensic Analysis Records

This directory records the active forensic investigation workflow, chronological action journal, artifact inventory, evidence correlation matrix, and reconstructed timeline.

## Files

- `investigation_journal.md` — Chronological log of examiner actions, tool versions, inputs, outputs, and limitations.
- `artifact_inventory.csv` — Inventory of examined and extracted artifacts with filesystem metadata and SHA-256 hashes.
- `results/evidence_correlation.csv` — Evidence correlation matrix mapping findings to hypotheses (H1–H5), confidence classifications, and alternative explanations.
- `results/timeline.csv` — Normalized chronological event timeline across filesystem, Registry, Event Log, Prefetch, LNK, and browser/email artifacts.
- `results/analysis_summary.json` — Machine-readable summary produced by `breachtrace` utility.
