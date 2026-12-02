# Autopsy Examination Log

**Status:** `EXECUTED — AUTOPSY 4.23.1`  
**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)  
**Tool Version:** Autopsy `4.23.1` (`C:\Program Files\Autopsy-4.23.1\`)  
**Case Directory:** `D:\AutopsyCases\CorporateBreach_INV-2026-001\`  
**Execution Date:** `2026-12-02`  

---

## 1. Case & Data Source Configuration

| Parameter | Actual Value Observed |
|---|---|
| **Case Name** | `CorporateBreach_INV-2026-001` |
| **Case Number / Examiner** | `INV-2026-001` / `Parth Bhardwaj` |
| **Data Source Path** | `C:\Users\bhard\.gemini\antigravity\scratch\corporatebreach-forensics\evidence\original\4Dell Latitude CPi.E01` |
| **Logical Size / Sector Size** | `4,871,301,120` bytes / `512` bytes |
| **Configured Time Zone** | `(GMT-6:00) Canada/Central` |
| **Ingest Start (`autopsy.log.0`)** | `2026-12-02 23:51:53.689` (Job ID `0`, file streaming mode) |
| **Ingest Completion (`autopsy.log.0`)** | `2026-12-02 23:55:52.530` (Duration: `3 min 59 sec`) |

---

## 2. Ingest Modules Recorded (`ingest_modules` Table)

19 ingest modules were registered in the ingest job:
- `Recent Activity 4.23.1`, `Hash Lookup 4.23.1`, `File Type Identification 4.23.1`, `Extension Mismatch Detector 4.23.1`, `Embedded File Extractor 4.23.1`, `Email Parser 4.23.1`, `Encryption Detection 4.23.1`, `Interesting Files Identifier 4.23.1`, `Picture Analyzer 4.23.1`, `Data Source Integrity 4.23.1`, `PhotoRec Carver 7.0`, `Virtual Machine Extractor 4.23.1`, `YARA Analyzer 4.23.1`, `Central Repository 4.23.1`, `Android Analyzer 4.23.1`, `Android Analyzer (aLEAPP) 4.23.1`, `iOS Analyzer (iLEAPP) 4.23.1`, `DJI Drone Analyzer 4.23.1`, `GPX Parser 1.2`.
- **Keyword Search Indexing Status:** `Files Indexed: 0` (`Keyword Search` ingest module was not executed during Ingest Job `0`).
- **Ingest Warnings Recorded:** `Embedded File Extractor` logged `DATAERROR` on `ModuleOutput\EFE\2879\0\11`, and `Interesting Files Identifier` flagged `Possible Zip Bomb` (`system.tgz` inside `My Documents/FOOTPRINTING/UNIX/unix_hack.tgz` skipped at 4 levels deep).

---

## 3. Verified Blackboard Artifact Counts (`autopsy.db`)

| Blackboard Artifact Type | Display Name | Count | Forensic Triage Notes |
|---|---|---|---|
| `TSK_WEB_HISTORY` | Web History | `887` | IE5 visited URLs (`2600.org`, `ethereal.com`, Yahoo Mail, downloads). |
| `TSK_PROG_RUN` | Run Programs | `81` | `NTUSER.DAT\UserAssist` & Prefetch program execution entries. |
| `RA_SHELL_BAG` | Shell Bags | `51` | Explorer folder traversal records. |
| `TSK_INSTALLED_PROG` | Installed Programs | `32` | Registry installed software list. |
| `TSK_WEB_COOKIE` | Web Cookies | `24` | IE5 cookie records. |
| `TSK_EXT_MISMATCH_DETECTED` | Extension Mismatch Detected | `9` | Files whose magic signature differs from extension. |
| `TSK_RECENT_OBJ` | Recent Documents | `8` | `Recent\*.lnk` entries (`yng13.lnk`, `Temp on m1200`, `keys.lnk`, `Receipt.lnk`). |
| `TSK_INTERESTING_ITEM` | Interesting Items | `6` | Ultra VNC, Microsoft TSC, Kaseya VSA, `Possible Zip Bomb`. |
| `TSK_WEB_BOOKMARK` | Web Bookmarks | `6` | IE Favorites (`Free Hotmail`, `MSN`, etc.). |
| `TSK_WEB_SEARCH_QUERY` | Web Search | `4` | Google queries `who am i` & `what is my ip` (`2004-08-25`, `1093430252`/`1093430271`). |
| `TSK_ACCOUNT` | Accounts | `2` | `iversen@vsfys1.fi.uib.no`, `schemers@stanford.edu` (from archived 1992 email). |
| `TSK_ENCRYPTION_SUSPECTED` | Encryption Suspected | `2` | High-entropy files flagged heuristically. |
| `TSK_DEVICE_ATTACHED` | USB Device Attached | `1` | **`ROOT_HUB` (`4&15736a3f&0`)** at `2004-08-27 20:38:10 IST` (`15:08:10 UTC`) — confirms **no USB flash drive**. |
| `TSK_EMAIL_MSG` | E-Mail Messages | `1` | Archived `Mon, 27 Jul 92` message (`stanford.edu`/`uib.no`) inside tool archive — **false positive** for 2004 breach activity. |
| `TSK_OS_INFO` | Operating System Information | `1` | `N-1A9ODN6ZXK4LQ`, `Microsoft Windows XP`. |

---

## 4. Captured Screenshots

- `evidence/screenshots/06_autopsy_case.png` — Add Data Source (`4Dell Latitude CPi.E01`, `(GMT-6:00) Canada/Central`).
- `evidence/screenshots/07_autopsy_ingest.png` — Ingest processing (`22%`) with initial `Recent Documents`, `Shell Bags`, and `USB Device Attached`.
- `evidence/screenshots/08_autopsy_artifacts.png` — Completed ingest (`USB Device Attached (1)` showing `ROOT_HUB` `4&15736a3f&0`).
- `evidence/screenshots/10_autopsy_timeline.png` — Autopsy `Timeline - Editor` (`16-Dec-1989` – `27-Aug-2004, 9:16:34 pm IST`).
