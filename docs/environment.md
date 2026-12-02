# Examination Environment Assessment (Phase P0)

**Investigation ID:** `INV-2026-001`  
**Assessment Date:** `2026-12-02`  
**Host Identifier:** Local Examination Workstation (`Windows 11 Home Single Language`)  

---

## 1. Host System Specifications

| Property | Observed Value |
|---|---|
| **Operating System** | Microsoft Windows 11 Home Single Language, Version `10.0.26200`, Build `26200` (64-bit) |
| **CPU Architecture** | 64-bit (x86_64) |
| **Physical RAM** | 15.33 GB total |
| **Storage (Baseline → Post-Cleanup)** | Drive `C:`: `2.18 GB` → `50.18 GB` free; Drive `D:`: `4.95 GB` → `11.09 GB` free |
| **Administrator Privileges** | `False` (non-elevated CLI shell; Autopsy installed by user interactively) |
| **WSL2 Subsystem** | Ubuntu (WSL2, Linux kernel `6.18.58.1-microsoft-standard-WSL2`, x86_64) |

---

## 2. Available Forensic & Supporting Tools

| Tool | Environment | Version / Path | Status |
|---|---|---|---|
| **Autopsy** | Windows 11 | `4.23.1` (`C:\Program Files\Autopsy-4.23.1\`) | **Available & Executed** |
| **Python** | Windows 11 | `3.13.15` (`C:\Users\bhard\AppData\Local\Programs\Python\Python313\python.exe`) | Available |
| **pytest** | Windows 11 | `9.2.0` | Available |
| **Git** | Windows 11 | `2.51.0.windows.2` (`C:\Program Files\Git\cmd\git.exe`) | Available |
| **Java SE** | Windows 11 | `21.0.7+8-LTS-245` (+ Autopsy bundled JRE `21.0.10`) | Available |
| **7-Zip** | Windows 11 | `25.00 (x64)` (`C:\Program Files\7-Zip\7z.exe`) | Available |
| **The Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`, `istat`)** | WSL2 Ubuntu | `4.12.1` (with `ewf` / `libewf2` support verified via `mmls -i list`) | Available & Executed |
| **EWF Tools (`ewfinfo`, `ewfverify`, `ewfexport`)** | WSL2 Ubuntu | `20140814` (`libewf2 20140814-1build3`) | Available & Executed |
| **SQLite3** | WSL2 Ubuntu / Python | `3.45.1` | Available |
| **Python Forensic/Doc Libraries** | Windows 11 | `regipy`, `python-evtx`, `LnkParse3`, `python-docx`, `matplotlib`, `reportlab`, `pypdf` | Available |

---

## 3. Unavailable Forensic Applications

| Application | Availability | Root Cause & Impact |
|---|---|---|
| **Exterro FTK Imager** | **NOT INSTALLED** | Exterro's download portal requires a business/institutional email address (blocking consumer domains). Recorded honestly as `NOT EXECUTED` in `evidence/logs/ftk_imager_examination.md` with manual execution instructions retained. |
| **GUI Hex Editors (HxD, WinHex)** | **NOT INSTALLED** | Binary/hex inspection performed via Autopsy Hex viewer, `xxd`, and Python binary readers. |
