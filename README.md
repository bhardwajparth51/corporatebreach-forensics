# CorporateBreach-Forensics

**Digital Forensic Investigation of a Suspected Corporate Insider Data Breach Using FTK Imager and Autopsy**  
*Investigation ID:* `INV-2026-001` | *Evidence ID:* `EVID-001`

---

## 1. Project Overview

`CorporateBreach-Forensics` is a reproducible academic digital forensics capstone investigation and supporting Python verification toolkit (**BreachTrace Analyzer**). It applies the forensic lifecycle **Preserve → Examine → Correlate → Validate → Interpret → Report** to an authentic public Windows workstation disk image from the NIST Computer Forensic Reference Data Sets (CFReDS) portal.

## 2. Investigation Scenario

> **Controlled Fictional Scenario:** A corporate workstation is examined after an internal alert raised concerns that an employee may have accessed sensitive company files, staged archives, used external storage, or deleted evidence. No real company or individual is accused.

## 3. Objectives

1. **Evidence Acquisition & Preservation:** Acquire a verifiable public forensic disk image, establish cryptographic hashes, and maintain a chain of custody.
2. **Evidence Examination:** Inspect partitions, NTFS metadata (`$MFT`), deleted files (`RECYCLER` / `INFO2`), Windows Registry, Event Logs, Prefetch, LNK shortcuts, browser history, and application logs.
3. **Data Leakage Assessment:** Evaluate potential exfiltration pathways (USB storage, optical media, SMB/FTP/HTTP, webmail, IRC, cloud sync) with explicit alternative explanations.
4. **Timeline Reconstruction:** Normalize multi-source timestamps to UTC (`TimeZoneInformation`: CDT / `UTC-05:00`) and produce a correlated chronological timeline.
5. **Supporting Tooling & QA:** Implement `breachtrace` (Python 3.13) with automated `pytest` verification.
6. **Academic Reporting:** Deliver a strict 5-page PDF and editable DOCX report alongside detailed repository documentation.

## 4. Dataset Source

- **Dataset:** NIST CFReDS *Hacking Case* (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)
- **Repository:** NIST Computer Forensic Reference Data Sets (`https://cfreds.nist.gov/`)
- **Format & Size:** EnCase 4 split EWF (`671,094,597` + `419,384,951` bytes compressed; `4,871,301,120` bytes / `4.5 GiB` logical NTFS)
- **Operating System:** Microsoft Windows XP (Build `2600`), `RegisteredOwner`: `Greg Schardt`, primary user profile: `Mr. Evil`

## 5. Evidence Preservation

- `4Dell Latitude CPi.E01` SHA-256: `96bebe80f00541bf28fbc2ef0b02b580082ee6ad58837e991852ae66f077ec31`
- `4Dell Latitude CPi.E02` SHA-256: `46bd09821dbb64675e5877d0ad7ec544a571fad5a3fd7fc3f0c3a16278887db5`
- Embedded EWF stream MD5 (`ewfverify 20140814`): `aee4fcd9301c03b3b054623ca261959a` (**SUCCESS**)
- Original segments and extracted binaries are excluded from Git via `.gitignore` and tracked in [`evidence/manifests/evidence_manifest.json`](evidence/manifests/evidence_manifest.json) and [`evidence/chain_of_custody.md`](evidence/chain_of_custody.md).

## 6. Tools Used

- **Autopsy `4.23.1`** (`C:\Program Files\Autopsy-4.23.1\`, case `CorporateBreach_INV-2026-001` — 19 ingest modules executed; genuine GUI screenshots in [`evidence/screenshots/`](evidence/screenshots/))
- **The Sleuth Kit `4.12.1`** (`mmls`, `fsstat`, `fls`, `icat`, `istat` with `libewf2`) in WSL2 Ubuntu
- **`ewf-tools 20140814`** (`ewfinfo`, `ewfverify`)
- **Python `3.13.15`** (`breachtrace`, `regipy`, `LnkParse3`, `matplotlib`, `reportlab`, `pypdf`, `python-docx`, `pytest 9.2.0`)
- **FTK Imager:** **Not installed / Not executed** (Exterro portal requires business email; disclosed in [`docs/environment.md`](docs/environment.md) and [`evidence/logs/ftk_imager_examination.md`](evidence/logs/ftk_imager_examination.md)).

## 7. Installation

```bash
git clone <repository-url>
cd corporatebreach-forensics
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -e .
pip install -r requirements.txt
```

## 8. Examination Methodology

See [`docs/methodology.md`](docs/methodology.md) and [`experiments/image_structure.md`](experiments/image_structure.md). All disk-image commands operated strictly read-only against the EWF container at NTFS partition offset `63`.

## 9. Artifact Categories Examined

- **Windows Registry:** `SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT` (`TimeZoneInformation`, `Enum\USBSTOR`, `Enum\PCMCIA`, `MountedDevices`, `TypedURLs`, `UserAssist`, `OpenSaveMRU`, `MountPoints2`)
- **Event & Setup Logs:** `SysEvent.Evt` (`141` records), `AppEvent.Evt` (`40` records), `SecEvent.Evt` (`0` records), `setupapi.log`
- **Recycle Bin & Deleted Entries:** `RECYCLER\...\INFO2` + intact `Dc1.exe–Dc4.exe`; NTFS MFT reuse verified via `istat`
- **Execution & Shortcuts:** Windows XP Prefetch (`.pf`), `Recent\*.lnk`, `Desktop\Tools\*.lnk`, `NetHood`
- **Browser, IRC & PCAP:** IE5 `index.dat` / `MSHist*`, 12 `mIRC` logs, `CuteFTP`, `Cain` (`0`-byte `.LST` files), and `interception.pcap` (`456` frames)

## 10. Timeline Reconstruction

- **27 verified events** spanning `2004-08-19T16:58:52Z` to `2004-08-27T15:46:28Z` (`experiments/results/timeline.csv`, `reports/timeline.json`, and `reports/figures/investigation_timeline.png`).

## 11. Data-Leakage Assessment

- **Verdict:** **Inconclusive / Unsupported for corporate document exfiltration.** While installation and execution of unauthorized reconnaissance/sniffing tools (`NetStumbler`, `Look@LAN`, `Cain`, `Ethereal`) and live Hotmail packet interception (`interception.pcap`) are corroborated, no corporate documents, no `USBSTOR` devices, no `CuteFTP` execution, and no outbound corporate file transfers were identified ([`docs/data-leakage-assessment.md`](docs/data-leakage-assessment.md)).

## 12. Python Utility Usage (`BreachTrace Analyzer`)

```bash
python -m breachtrace hash --file evidence/extracted_artifacts/browser_comms/interception.pcap
python -m breachtrace verify --manifest evidence/manifests/evidence_manifest.json
python -m breachtrace validate --input experiments/artifact_inventory.csv --kind inventory --base-dir .
python -m breachtrace validate --input experiments/results/evidence_correlation.csv --kind correlation
python -m breachtrace timeline --input experiments/results/timeline.csv --output reports/timeline.json
python -m breachtrace report --input experiments/results/timeline.csv --output reports/investigation_summary.md --manifest evidence/manifests/evidence_manifest.json --correlations experiments/results/evidence_correlation.csv
```

## 13. Test Execution

```bash
python -m pytest -v
```

All **25 unit tests** pass (`evidence/logs/python_test_results.txt`).

## 14. Report Location

- **PDF (6 pages):** [`reports/CapstoneProject3_ParthBhardwaj.pdf`](reports/CapstoneProject3_ParthBhardwaj.pdf)
- **Editable DOCX:** [`reports/CapstoneProject3_ParthBhardwaj.docx`](reports/CapstoneProject3_ParthBhardwaj.docx)

## 15. Limitations

See [`docs/limitations.md`](docs/limitations.md) (FTK Imager unavailability due to business-email gate, Autopsy Keyword Search omitted in Ingest Job 0, disabled `SecEvent.Evt` auditing, absence of volatile RAM/router logs, MFT slot reuse, and host AV quarantine on 3 extracted `.exe` installers).

## 16. References

See [`docs/references.md`](docs/references.md).
