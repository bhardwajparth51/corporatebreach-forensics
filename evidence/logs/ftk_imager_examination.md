# FTK Imager Examination Log

**Status:** `NOT EXECUTED — APPLICATION UNAVAILABLE IN EXAMINATION ENVIRONMENT`  
**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)  
**Check Date:** `2026-12-02`  

---

## 1. Availability Disclosure

Exterro / AccessData **FTK Imager** was checked across `C:\Program Files`, `C:\Program Files (x86)`, `%LOCALAPPDATA%\Programs`, `%APPDATA%`, and the Windows Registry Uninstall keys. No FTK Imager installation was found. Installation could not be performed within this session due to standard user privileges (`Admin=False`) and constrained free space on `C:\`.

Per evidence integrity rules, **no results from Sleuth Kit, `ewf-tools`, or Python parsers are attributed to FTK Imager**, and no artificial GUI screenshots were generated.

---

## 2. Manual Execution Procedure (For Examiner on Windows Host)

Once FTK Imager is installed on a Windows examination workstation with sufficient workspace storage:

1. **Launch FTK Imager** (`FTK Imager.exe`) and record the exact version from `Help -> About FTK Imager`.
2. **Add Evidence Item:**
   - Select `File -> Add Evidence Item...` -> `Image File` -> Next.
   - Browse to `evidence/original/4Dell Latitude CPi.E01` (ensure `4Dell Latitude CPi.E02` is in the same directory).
   - Click `Finish`.
3. **Verify Image Integrity:**
   - Right-click the loaded evidence item in the Evidence Tree -> `Verify Drive/Image...`.
   - Record the computed MD5/SHA-1 verification result and compare against the EWF stored MD5 (`aee4fcd9301c03b3b054623ca261959a` expected from E01 stream).
   - Capture screenshot: `evidence/screenshots/03_ftk_image_loaded.png`.
4. **Inspect Partition & Filesystem Structure:**
   - Expand `4Dell Latitude CPi.E01` -> `Partition 1 (NTFS)` -> `[root]`.
   - Browse `Documents and Settings\Mr. Evil\`, `Program Files\`, `WINDOWS\system32\config\`, `WINDOWS\Prefetch\`, and `RECYCLER\`.
   - Capture screenshot of directory tree: `evidence/screenshots/04_ftk_filesystem.png`.
5. **Examine Deleted Files & Hexadecimal Remnants:**
   - Identify deleted entries marked with a red `X` icon in the File List pane (including `RECYCLER` and unallocated/deleted user files).
   - Switch the bottom viewer to **Hex** view for selected deleted files, archives, and `$MFT` / `$Boot` structures to inspect file headers (`MZ`, `PK`, `regf`, `ElfFile`/`.evt` `LfLe`) and signatures.
   - Capture screenshot: `evidence/screenshots/05_ftk_deleted_hex.png`.
6. **Export Verification:**
   - Export selected files read-only via `Right-click -> Export Files...` into `evidence/extracted_artifacts/ftk_manual/` and verify SHA-256 hashes using `python -m breachtrace hash --dir evidence/extracted_artifacts/ftk_manual/`.
