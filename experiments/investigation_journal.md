# Investigation Journal — CorporateBreach-Forensics

**Investigation ID:** `INV-2026-001`  
**Examiner:** Automated Forensic Investigation Agent (under Supervisor Review)  
**Session Date:** `2026-12-02`  

---

## Journal Entries

| Entry | Timestamp (Local +05:30) | Evidence ID | Tool & Version | Operation | Input | Output | Result / Notes |
|---|---|---|---|---|---|---|---|
| J-001 | 2026-12-02 21:49 | N/A | Windows PowerShell 5.1 / CIM | Phase P0 environment inspection | Local host | `docs/environment.md` | Windows 11 Home 10.0.26200, 15.33 GB RAM, C:\ 2.18 GB free, D:\ 4.95 GB free, Admin=False. FTK Imager & Autopsy not installed. |
| J-002 | 2026-12-02 22:11 | N/A | WSL2 `apt-get` (root) | Install CLI forensic suite | Ubuntu apt repo | `sleuthkit 4.12.1`, `ewf-tools 20140814`, `sqlite3 3.45.1` | Installed cleanly; verified `ewf` support via `mmls -i list`. |
| J-003 | 2026-12-02 22:14–22:17 | `EVID-001` | Python `requests` / `hashlib` | Acquire `4Dell Latitude CPi.E01` + `.E02` | NIST CFReDS Archive | `evidence/original/` (`D:\corporatebreach-evidence\original\`) | `.E01`: 671,094,597 B (SHA-256 `96bebe80...`); `.E02`: 419,384,951 B (SHA-256 `46bd0982...`). Relocated to D: via junction after C: reached capacity. |
| J-004 | 2026-12-02 22:21–22:24 | `EVID-001` | `ewfinfo`, `ewfverify`, `mmls`, `fsstat`, `breachtrace` | Integrity verification & partition analysis | `4Dell Latitude CPi.E01` | `acquisition.log`, `evidence_manifest.json`, `image_structure.md` | `ewfverify: SUCCESS` across `4,871,301,120` B (MD5 `aee4fcd9301c03b3b054623ca261959a`); Partition 2 NTFS offset `63`, MFT entries `0–12,305`. |
| J-005 | 2026-12-02 22:22–22:25 | `EVID-001` | `fls 4.12.1`, `icat` | Filesystem listing & selective read-only extraction | NTFS offset `63` | `fls_full_listing.txt` (12,545 lines), `160` extracted artifacts (28.29 MB) | Extracted Registry hives, `.Evt` logs, `setupapi.log`, `RECYCLER`, Prefetch, LNKs, IE `index.dat`, mIRC logs, and archives. |
| J-006 | 2026-12-02 22:26–22:30 | `EVID-001` | `regipy`, `LnkParse3`, `istat`, Python parsers | Deep artifact examination | `extracted_artifacts/` | `docs/artifact-analysis.md` | Confirmed `TimeZoneInformation` CDT (`-05:00`), absent `USBSTOR`, `Compaq WL110` install, `4.12.220.254` SMB/FTP/HTTP, `interception.pcap` (456 frames), `INFO2` `Dc1–Dc4`. |
| J-007 | 2026-12-02 22:31–22:36 | `EVID-001` | `breachtrace` CLI & `matplotlib` | Inventory, correlation, timeline & visualization | Analysis findings | `artifact_inventory.csv` (32), `evidence_correlation.csv` (12), `timeline.csv` (27), `investigation_timeline.png` | All CSVs validated; host Defender blocked direct Windows PE read of `Dc1/Dc3/Dc4` (verified via WSL `icat` hashes). |
| J-008 | 2026-12-02 22:15 | N/A | `pytest 9.2.0` | Automated unit test execution | `tests/` (5 files) | `evidence/logs/python_test_results.txt` | **25/25 unit tests PASSED** in 0.67s. |
