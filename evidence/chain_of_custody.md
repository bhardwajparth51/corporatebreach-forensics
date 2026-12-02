# Chain of Custody Record

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`EVID-001-S1`, `EVID-001-S2`)  
**Item Description:** EnCase 4 split disk image (`4Dell Latitude CPi.E01`, `4Dell Latitude CPi.E02`) from NIST CFReDS *Hacking Case* (4.5 GiB physical fixed-disk image, Dell Latitude CPi `sn# VLQLW`, Windows XP NTFS).  

---

## 1. Evidence Identification & Initial Acquisition

| Field | Value |
|---|---|
| **Originating Source** | NIST Computer Forensic Reference Data Sets (`https://cfreds.nist.gov/`) |
| **Download URL (Segment 1)** | `https://cfreds-archive.nist.gov/images/4Dell%20Latitude%20CPi.E01` |
| **Download URL (Segment 2)** | `https://cfreds-archive.nist.gov/images/4Dell%20Latitude%20CPi.E02` |
| **Original Acquisition Date (EWF Header)** | `2004-09-22 14:06:04` (Examiner: Shane Robinson, EnCase `4.19a`) |
| **Repository Acquisition Date (UTC)** | `2026-12-02T16:43:51Z` (`.E01`) and `2026-12-02T16:46:57Z` (`.E02`) |
| **Segment 1 SHA-256 / MD5** | `96bebe80f00541bf28fbc2ef0b02b580082ee6ad58837e991852ae66f077ec31` / `943243e71eda7481fee7b83f06698993` |
| **Segment 2 SHA-256 / MD5** | `46bd09821dbb64675e5877d0ad7ec544a571fad5a3fd7fc3f0c3a16278887db5` / `4931253cc91dffdef5867c3dfbd99516` |
| **Embedded EWF Stream MD5 (`ewfverify`)** | `aee4fcd9301c03b3b054623ca261959a` (**SUCCESS** across all `4,871,301,120` logical bytes) |
| **Storage Location** | `evidence/original/` (NTFS junction to `D:\corporatebreach-evidence\original\`) |

---

## 2. Access & Handling Log

| Seq | Date / Time (UTC) | Handler | Action Performed | Location / Target | Integrity Verification |
|---|---|---|---|---|---|
| 1 | `2026-12-02T16:43:51Z` | Forensic Agent | Stream-downloaded `4Dell Latitude CPi.E01` (671,094,597 bytes) and computed initial SHA-256/MD5 | `evidence/original/` (initially C:, relocated intact to `D:\corporatebreach-evidence\original\` due to C: space constraint) | SHA-256 & MD5 recorded |
| 2 | `2026-12-02T16:46:57Z` | Forensic Agent | Stream-downloaded `4Dell Latitude CPi.E02` (419,384,951 bytes) to `D:\corporatebreach-evidence\original\` and linked via NTFS junction | `evidence/original/` -> `D:\corporatebreach-evidence\original\` | SHA-256 & MD5 recorded |
| 3 | `2026-12-02T16:53:29Z` | Forensic Agent | Executed read-only `ewfinfo 20140814` and `ewfverify 20140814` against `4Dell Latitude CPi.E01` | `evidence/original/` (read-only) | `ewfverify: SUCCESS` (`aee4fcd9301c03b3b054623ca261959a`) |
| 4 | `2026-12-02T16:51–17:05Z` | Forensic Agent | Executed read-only `mmls`, `fsstat`, `fls`, `icat`, and `istat` (Sleuth Kit `4.12.1`) to inspect metadata and export selected artifacts to `evidence/extracted_artifacts/` | `evidence/extracted_artifacts/` | Exported artifacts individually SHA-256 hashed |
| 5 | Final Verification | Forensic Agent | Executed `python -m breachtrace verify --manifest evidence/manifests/evidence_manifest.json` | `evidence/original/` | Re-hashed both segments against manifest |

---

## 3. Preservation Controls

- All tools (`ewfinfo`, `ewfverify`, `mmls`, `fsstat`, `fls`, `icat`, `istat`) operated strictly read-only on `evidence/original/`.
- No raw uncompressed working image (`4.5 GiB`) was written to disk due to storage constraints; selective artifacts were extracted read-only via `icat` into `evidence/extracted_artifacts/` for downstream parsing.
- Original segment files are excluded from Git version control via `.gitignore`.
