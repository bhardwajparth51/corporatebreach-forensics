# Evidence Acquisition & Preservation Report

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`EVID-001-S1`, `EVID-001-S2`)  
**Acquisition Date (Local Examination):** `2026-12-02`  

---

## 1. Candidate Dataset Evaluation (Phase P2)

Before acquiring evidence, three public datasets from NIST CFReDS and Digital Corpora were evaluated against investigative relevance and host storage limits (`2.18 GB` free on `C:\`, `4.95 GB` free on `D:\`):

| Candidate Dataset | Repository | Format & Size | Operating System / Filesystem | Scenario & Artifacts | Suitability Decision |
|---|---|---|---|---|---|
| **Data Leakage Case (PC Image)** | NIST CFReDS | `.7z.001–.003` (~5.05 GB compressed; ~20 GB raw) | Windows 7 / NTFS | Insider theft via USB, CD-R, Google Drive, email | **Rejected for local host** — compressed and raw sizes exceed `C:\` (2.18 GB) and `D:\` (4.95 GB) capacity. |
| **NPS 2008 M57 Jean** | Digital Corpora | `.E01/.E02` (2.83 GiB compressed; 10 GiB raw) | Windows XP / NTFS | Corporate executive laptop exfiltration | **Rejected for local host** — compressed segments exceed `C:\` free space and leave insufficient working margin on `D:\`. |
| **Hacking Case (`4Dell Latitude CPi`)** | NIST CFReDS | EnCase 4 `.E01` + `.E02` (**1.02 GiB** compressed; **4.5 GiB** raw) | Windows XP / NTFS | Abandoned corporate/suspect Dell Latitude CPi laptop (`sn# VLQLW`) with user profile `Mr. Evil`, Registry, Event Logs, Prefetch, LNK, IE history, IRC logs, network/cracking tools, and Recycle Bin | **Selected (Primary Image)** — fits cleanly in local storage and allows read-only direct `.E01` analysis via Sleuth Kit `4.12.1` (`libewf2`). |

---

## 2. Provenance & Acquisition Verification

- **Repository:** NIST Computer Forensic Reference Data Sets (CFReDS) — `https://cfreds.nist.gov/`
- **Direct URLs:**
  - `https://cfreds-archive.nist.gov/images/4Dell%20Latitude%20CPi.E01`
  - `https://cfreds-archive.nist.gov/images/4Dell%20Latitude%20CPi.E02`
- **Original Acquisition Header (`ewfinfo 20140814`):**
  - Case Number: `Greg Schardt` | Description: `Dell Latitude CPi` | Examiner: `Shane Robinson`
  - Notes: `sn# VLQLW  hdsn# RQQF7429`
  - Original Acquisition Date: `Wed Sep 22 14:06:04 2004` using EnCase `4.19a` on `Windows XP`
- **Reference Hash Status:**
  - The CFReDS Hacking Case archive includes `SCHARDT.LOG` with MD5 values for the split raw `SCHARDT.001–.008` DD segments rather than standalone SHA-256 digests for `.E01`/`.E02`.
  - However, the `.E01` container embeds the authoritative EnCase logical stream MD5 digest: `aee4fcd9301c03b3b054623ca261959a`.
  - Integrity was therefore verified at **two independent levels**:
    1. Segment-level cryptographic SHA-256 and MD5 hashing upon download.
    2. Full logical stream decompression and MD5 verification via `ewfverify 20140814`.

| Segment / Stream | Size (Bytes) | SHA-256 | MD5 | Verification |
|---|---|---|---|---|
| `4Dell Latitude CPi.E01` (`EVID-001-S1`) | `671,094,597` | `96bebe80f00541bf28fbc2ef0b02b580082ee6ad58837e991852ae66f077ec31` | `943243e71eda7481fee7b83f06698993` | Verified via `breachtrace verify` |
| `4Dell Latitude CPi.E02` (`EVID-001-S2`) | `419,384,951` | `46bd09821dbb64675e5877d0ad7ec544a571fad5a3fd7fc3f0c3a16278887db5` | `4931253cc91dffdef5867c3dfbd99516` | Verified via `breachtrace verify` |
| Uncompressed Logical Drive Stream | `4,871,301,120` | N/A (MD5 stored in EWF) | `aee4fcd9301c03b3b054623ca261959a` | `ewfverify: SUCCESS` (2m16s, 34 MiB/s) |

---

## 3. Preservation Controls

- Original segments reside in `D:\corporatebreach-evidence\original\` and are exposed at `evidence/original/` via an NTFS directory junction so the repository remains self-contained without exhausting `C:\` free space.
- All forensic examination commands (`ewfinfo`, `ewfverify`, `mmls`, `fsstat`, `fls`, `icat`, `istat`) operated strictly read-only against the EWF container.
- Extracted artifacts are stored separately under `evidence/extracted_artifacts/` and individually hashed in `experiments/artifact_inventory.csv`.
