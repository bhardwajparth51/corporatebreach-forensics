# Investigation Limitations & Constraints

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001`  

---

## 1. Environment & Tooling Limitations

1. **FTK Imager Unavailable / Autopsy Scope:** Exterro FTK Imager was not installed on the examination host because Exterro's official download portal blocks consumer email domains and requires a business email address (`NOT EXECUTED` in `evidence/logs/ftk_imager_examination.md`). **Autopsy `4.23.1`** was installed and executed (`CorporateBreach_INV-2026-001`, 19 ingest modules), though the `Keyword Search` ingest module was omitted from Ingest Job `0` (`Files Indexed: 0`), `Embedded File Extractor` logged one `DATAERROR` (`EFE\2879\0\11`), and `system.tgz` inside `unix_hack.tgz` was skipped as a depth-4 zip-bomb warning.
2. **Host Storage Isolation (`C:\` vs `D:\`):** Due to critical free-space pressure on `C:\`, the `.E01/.E02` evidence segments and extracted artifacts reside on `D:\corporatebreach-evidence\` and are linked via standard Windows NTFS directory junctions at `evidence/original` and `evidence/extracted_artifacts`.
3. **Host Antivirus Interception of Extracted PEs (`Dc1.exe`, `Dc3.exe`, `Dc4.exe`):** Windows Defender Real-Time Protection blocked direct Windows Python file-read (`Errno 22: Invalid argument`) on three extracted 2004 setup binaries (`lalsetup250.exe`, `WinPcap_3_01_a.exe`, `ethereal-setup-0.10.6.exe`). Their sizes and SHA-256 digests were verified via WSL `icat` stream hashing prior to disk write and recorded honestly in `experiments/artifact_inventory.csv` with `NOT_EXPORTED` status for host-side Windows validation.

---

## 2. Dataset & Evidentiary Limitations

1. **Security Event Log Empty (`SecEvent.Evt`):** `SecEvent.Evt` (`65,536` bytes) contained `0` event records because Windows XP Security auditing was not enabled on the suspect system. Consequently, interactive logon/logoff, privilege use, and object-access audit events are absent.
2. **No Volatile RAM or Network Perimeter Logs:** Only the static disk image (`4Dell Latitude CPi.E01/.E02`) was available; volatile memory (`pagefile.sys` / live RAM), firewall logs, ISP records, and remote host `4.12.220.254` (`m1200`) contents could not be examined.
3. **Prefetch & UserAssist Granularity:** Windows XP Prefetch and `UserAssist` retain run counts and only the **most recent** execution timestamp per executable, preventing reconstruction of earlier run timestamps for multi-run applications (e.g., `IEXPLORE.EXE` x18, `CAIN.EXE` x2).
4. **Deleted MFT Slot Reuse:** Several older deleted file entries (`wizdata.dat` inode `10091`, `yahoo[2]` inode `11156`, `txtsetup.sif` inode `333`) had their MFT records reallocated to newer active files, preventing content recovery from those metadata slots. Full unallocated cluster carving across all `4.5 GiB` was not executed due to `C:\` / `D:\` storage bounds.
5. **External Webmail & Scenario Mapping:** The selected NIST CFReDS *Hacking Case* image (`Windows XP`, 2004) predates modern cloud-sync clients (OneDrive, Dropbox, Google Drive) and contains network reconnaissance/cracking toolkits rather than corporate financial/HR documents. As required by forensic integrity rules, the absence of corporate documents and USB storage (`USBSTOR`) is reported truthfully rather than forced to match a positive breach hypothesis.
