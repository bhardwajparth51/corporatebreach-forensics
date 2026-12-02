# Forensic Examination Methodology

**Investigation ID:** `INV-2026-001`  
**Core Principle:** Preserve → Examine → Correlate → Validate → Interpret → Report  

---

## 1. Evidence Preservation & Integrity Verification

1. Acquire raw/EWF disk image segments directly into `evidence/original/` (backed by `D:\corporatebreach-evidence\original\` via NTFS junction to isolate large evidence from `C:\`).
2. Never mount read-write or execute tools that modify `evidence/original/`.
3. Immediately compute cryptographic hashes (**SHA-256** and **MD5**) of every downloaded segment using read-only streaming (`breachtrace.hashing` / Python `hashlib`) and record them in `evidence/manifests/evidence_manifest.json` and `evidence/chain_of_custody.md`.
4. Verify internal Expert Witness Format (EWF) stream integrity and acquired hash using `ewfinfo` and `ewfverify` (`ewf-tools 20140814`), cross-checking against any published NIST CFReDS reference metadata.

## 2. Partition & Filesystem Examination

1. Enumerate partition tables via `mmls` (The Sleuth Kit `4.12.1`, reading `.E01/.E02` natively via `libewf`).
2. Inspect filesystem superblock/boot parameters via `fsstat -o <offset>` to confirm cluster size, NTFS version, volume serial number, and MFT bounds.
3. Enumerate allocated and deleted directory entries recursively via `fls -r -p -m / -o <offset>` to generate both human-readable listings and Sleuth Kit bodyfile MACB timelines.

## 3. Selective Artifact Extraction & Read-Only Analysis

Artifacts are extracted read-only via `icat -o <offset> <image> <inode>` into `evidence/extracted_artifacts/` and immediately SHA-256 hashed:

1. **Windows Registry Hives (`WINDOWS\system32\config\SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, plus user `NTUSER.DAT`)** — Parsed with Python `regipy` to extract OS version, timezone (`TimeZoneInformation`), computer name, user accounts, `USBSTOR` / `MountedDevices`, `RunMRU`, `RecentDocs`, `UserAssist`, and `TypedURLs`.
2. **Windows Event Logs (`WINDOWS\system32\config\*.evt`)** — Inspected for Windows XP legacy `.evt` (`LfLe`) event records (System, Security, Application) and audit configuration status.
3. **Filesystem Metadata (`istat`) & Deleted Entries (`fls -d`, `RECYCLER`)** — Distinguish NTFS `$STANDARD_INFORMATION` vs `$FILE_NAME` timestamps and evaluate recoverability of deleted files (`INFO2` / deleted MFT entries).
4. **Prefetch (`WINDOWS\Prefetch\*.pf`) & LNK Shortcuts (`Recent\*.lnk`)** — Parsed with Python (`LnkParse3` and Windows XP SCCA Prefetch binary parser) to corroborate execution counts, last-run timestamps, and target file references.
5. **Browser, Email & Application Artifacts** — Inspect Internet Explorer (`index.dat`, `History.IE5`, `Temporary Internet Files`), Netscape/Mozilla/Outlook Express mailboxes if present, installed utilities, documents, and compressed archives using `sqlite3`, `7z`, and Python read-only parsers.

## 4. Correlation, Timeline Normalization & Neutral Interpretation

1. Normalize verified timestamps to UTC while preserving original timestamps and explicitly documenting timezone provenance from `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`.
2. Correlate multi-source findings into `experiments/results/evidence_correlation.csv` using the 7-tier confidence scale (`Confirmed observation` through `Not examined`) and document at least one alternative benign explanation per finding.
3. Cross-validate all exported artifacts and CSV schemas using `breachtrace` (`verify`, `validate`, `timeline`, `report`).
