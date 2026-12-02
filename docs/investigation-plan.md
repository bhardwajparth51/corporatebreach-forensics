# Investigation Plan — CorporateBreach-Forensics

**Investigation ID:** `INV-2026-001`  
**Title:** Digital Forensic Investigation of a Suspected Corporate Insider Data Breach Using FTK Imager and Autopsy  
**Methodology Principle:** Preserve → Examine → Correlate → Validate → Interpret → Report  

---

## 1. Controlled Fictional Investigation Scenario

> **Notice:** This is a controlled fictional corporate investigation scenario designed to evaluate digital forensic methodology against an authentic public forensic disk image from the NIST Computer Forensic Reference Data Sets (CFReDS) portal. No real company or individual is accused.

A corporate enterprise workstation (assigned to a technical employee/contractor) was recovered after an internal security alert raised concerns that the user may have accessed sensitive internal files, staged or archived documents, connected external removable storage devices, utilized unauthorized network/system tools, or deleted relevant files prior to departing or abandoning the workstation.

Potentially sensitive or relevant artifact categories under review include:
- Internal documents, configuration notes, and text records
- Source-code or specialized utility archives
- User profile data, desktop/document staging directories, and temporary files
- Removable storage connection records
- Browser history, webmail, and network/transfer utility traces
- Deleted files, Recycle Bin metadata, and unallocated remnants

---

## 2. Investigation Questions (Q1–Q9)

| ID | Question | Focus |
|---|---|---|
| **Q1** | **File presence** | Were potentially sensitive or policy-relevant documents/files present on the examined system? |
| **Q2** | **File activity** | Are there artifacts indicating files were accessed, modified, renamed, copied, or deleted? |
| **Q3** | **Deleted information** | Can deleted files, Recycle Bin items, or metadata remnants be identified and recovered? |
| **Q4** | **External devices** | Were USB storage devices or other external storage devices connected to the system? |
| **Q5** | **Data transfer** | Are there artifacts supporting possible transfer of files to external storage or remote endpoints? |
| **Q6** | **Browser & network activity** | Are there relevant browser history, downloads, uploads, webmail, or network-tool records? |
| **Q7** | **User activity** | Which user accounts and application profiles are associated with the examined artifacts? |
| **Q8** | **Timeline** | Can a defensible chronological sequence of relevant events be reconstructed across artifacts? |
| **Q9** | **Evidence strength** | Which findings are directly observed, corroborated, circumstantial, or inconclusive? |

---

## 3. Investigative Hypotheses (H1–H5)

All hypotheses are neutral starting propositions tested against observed evidence—never predetermined conclusions.

### H1 — Presence of Sensitive or Policy-Relevant Files
- **Proposition:** Potentially sensitive documents or unauthorized corporate/technical files were present on the suspect system.
- **Evidence Required:** Verified filesystem entries, document contents, archives, or user-directory listings with cryptographic hashes.
- **Assessment Criteria:** Confirmed only if specific files and their contents are directly observed and hashed.
- **Current Status:** Pending evidence acquisition and examination.

### H2 — Document Access, Staging, or Collection Activity
- **Proposition:** Relevant files were accessed, opened, or collected into staging folders or archives.
- **Evidence Required:** LNK shortcut files, `RecentDocs`, `UserAssist`, Jump Lists, Prefetch entries, archive member inventories, or correlated `$MFT` timestamps.
- **Assessment Criteria:** File presence alone does not prove user access; requires corroboration from user-activity artifacts.
- **Current Status:** Pending examination.

### H3 — External Storage Device Usage
- **Proposition:** One or more USB or removable storage devices were connected to the examined system.
- **Evidence Required:** Windows Registry `SYSTEM\CurrentControlSet\Enum\USBSTOR`, `MountedDevices`, `MountPoints2`, `DeviceClasses`, and `setupapi` device installation logs.
- **Assessment Criteria:** Registry device records prove historical installation/connection only—not file transfer—unless corroborated.
- **Current Status:** Pending examination.

### H4 — Attempted or Completed Data Transfer / Exfiltration
- **Proposition:** Artifacts indicate attempted or completed transfer of files via removable media, cloud storage, browser upload, email, or file-transfer utilities.
- **Evidence Required:** Correlated USB drive-letter/volume-serial mapping with LNK/shellbag targets, email client databases/attachments, browser upload/transfer logs, or cloud-sync databases.
- **Assessment Criteria:** Browser visits or USB connections alone are circumstantial; actual transfer requires artifact-level proof of file destination or outbound payload.
- **Current Status:** Pending examination.

### H5 — Deletion or Concealment Attempts
- **Proposition:** Relevant files or artifacts were deleted or subjected to concealment/anti-forensic actions.
- **Evidence Required:** Deleted NTFS `$MFT` records, Recycle Bin metadata (`INFO2` / `$I`+`$R`), unallocated/carved remnants, or execution traces of deletion/wiping tools.
- **Assessment Criteria:** Deletion does not automatically establish malicious intent; ordinary user cleanup must be evaluated as an alternative explanation.
- **Current Status:** Pending examination.

---

## 4. Evidence Integrity & Classification Standard

Every finding will be categorized strictly as:
1. **Confirmed observation** — Directly observed and independently hash/metadata validated.
2. **Corroborated finding** — Supported by two or more independent artifact families.
3. **Probable interpretation** — Supported by evidence, though benign alternatives remain plausible.
4. **Circumstantial indicator** — Consistent with a hypothesis, insufficient to establish it.
5. **Inconclusive** — Available evidence cannot resolve the investigative question.
6. **Not identified** — No supporting artifact was found during documented examination.
7. **Not examined** — Tool or environment limitation prevented examination.
