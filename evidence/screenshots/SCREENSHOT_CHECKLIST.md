# Screenshot & Visual Evidence Record

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)  

---

## 1. Genuine Captured Screenshots (`evidence/screenshots/`)

| Figure / File | Tool & Version | Operation & Visible Details | Related Finding |
|---|---|---|---|
| [`06_autopsy_case.png`](06_autopsy_case.png) | Autopsy `4.23.1` | **Add Data Source (Step 3):** Case `CorporateBreach_INV-2026-001` loading `evidence/original/4Dell Latitude CPi.E01` with Time Zone `(GMT-6:00) Canada/Central`. | Evidence acquisition & timezone alignment |
| [`07_autopsy_ingest.png`](07_autopsy_ingest.png) | Autopsy `4.23.1` | **Ingest Processing:** Image mounted (`4871301120` B, `512` B sector); ingest running (`22%`) showing early `Recent Documents (8)`, `Shell Bags (51)`, `USB Device Attached (1)`. | Automated ingest verification |
| [`08_autopsy_artifacts.png`](08_autopsy_artifacts.png) | Autopsy `4.23.1` | **Blackboard Artifacts:** Ingest 100% complete (`887` Web History, `81` Run Programs, `32` Installed Programs); `USB Device Attached (1)` displays `ROOT_HUB` (`4&15736a3f&0`) at `2004-08-27 20:38:10 IST`. | **F-004** (Confirms no USB mass storage) |
| [`10_autopsy_timeline.png`](10_autopsy_timeline.png) | Autopsy `4.23.1` | **Timeline Editor:** Logarithmic event-count timeline spanning `16-Dec-1989` to `27-Aug-2004, 9:16:34 pm IST` (`15:46:34 UTC`) showing peak 2004 activity across all categories. | Timeline corroboration |

---

## 2. Generated Data Visualization (`reports/figures/`)

- [`reports/figures/investigation_timeline.png`](../../reports/figures/investigation_timeline.png) — Programmatic `matplotlib` scatter/annotation chart built directly from `experiments/results/timeline.csv` (`27` verified events).

---

## 3. Remaining Optional Manual Screenshots (FTK Imager / CLI)

| Filename | Tool | Notes |
|---|---|---|
| `01_dataset_source.png` | Web Browser | Optional capture of `https://cfreds.nist.gov/` Hacking Case page |
| `02_evidence_hash.png` | PowerShell | Optional capture of `python -m breachtrace verify --manifest evidence/manifests/evidence_manifest.json` |
| `03_ftk_image_loaded.png` – `05_ftk_deleted_hex.png` | FTK Imager | Not captured (`FTK Imager` unavailable — Exterro download requires business email) |
