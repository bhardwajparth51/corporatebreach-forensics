# Forensic Artifact Analysis Report (Phase P6)

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)  
**Examination Tools:** The Sleuth Kit `4.12.1` (`mmls`, `fsstat`, `fls`, `icat`, `istat`), `ewf-tools 20140814`, Python `regipy`, `LnkParse3`, and custom read-only binary parsers (`INFO2`, WinXP `SCCA` Prefetch, `.Evt`, `libpcap`, IE `index.dat`).  

---

## 1. Windows Registry Examination

### 1.1 System Identity & Time Zone (`SYSTEM`, `SOFTWARE`, `SAM`)
- **Computer Name (`SYSTEM\ControlSet001\Control\ComputerName\ComputerName`):** `N-1A9ODN6ZXK4LQ`
- **OS Build (`SOFTWARE\Microsoft\Windows NT\CurrentVersion`):** `Microsoft Windows XP`, Build `2600`, `InstallDate = 1092955707` (`2004-08-19T22:48:27Z`), `RegisteredOwner = 'Greg Schardt'`
- **Time Zone (`SYSTEM\ControlSet001\Control\TimeZoneInformation`):** `Central Standard Time` / `Central Daylight Time` (`Bias = 360` min, `ActiveTimeBias = 300` min = **UTC-05:00 CDT** during August 2004).
- **Local Accounts (`SAM\SAM\Domains\Account\Users\Names`):** `Administrator`, `Guest`, `HelpAssistant`, **`Mr. Evil`** (SID `S-1-5-21-2000478354-688789844-1708537768-1003`), `SUPPORT_388945a0`.

### 1.2 External & Storage Device Artifacts (`SYSTEM`, `NTUSER.DAT`, `setupapi.log`)
- **`ControlSet001\Enum\USBSTOR`:** **NOT PRESENT** (zero USB mass-storage device records).
- **`ControlSet001\Enum\STORAGE\RemovableMedia`:** **NOT PRESENT**.
- **`ControlSet001\Enum\USB`:** Only `ROOT_HUB\4&15736a3f&0`.
- **`MountedDevices` & `NTUSER.DAT\MountPoints2`:**
  - `\DosDevices\C:` (`\??\Volume{aa630442-...}`) — Fixed internal NTFS drive.
  - `\DosDevices\D:` (`\??\Volume{aa630441-...}`) — `IDE#CdRomTOSHIBA_CD-ROM_XM-1902B`, `_AutorunStatus` updated `2004-08-20T15:21:27Z`.
- **`ControlSet001\Enum\PCMCIA` & `WINDOWS\setupapi.log`:** `Compaq WL110 Wireless LAN PC Card` (`PCMCIA\COMPAQ-COMPAQ_WL110_PC_CARD-E648\1`) installed at `2004/08/27 10:31:18` CDT (`2004-08-27T15:31:18Z`).

### 1.3 User Activity (`NTUSER.DAT` — `Mr. Evil`)
- **`TypedURLs`:** `http://www.maktoob.com/`, `http://www.ethereal.com/`, `http://www.wardriving.com/`, `http://4.12.220.254/temp/`, `ftp://4.12.220.254/temp`, `ftp://4.12.220.254`, `http://www.drudgereport.com/`, `http://www.majorgeeks.com/`, `http://www.yahoo.com/`, `http://www.2600.org/`.
- **`RunMRU`:** `a='www.cnn.com\1'`, `b='cmd\1'`, `c='www.google.com\1'`, `d='telnet\1'`.
- **`OpenSaveMRU` (`*`, `exe`):** `lalsetup250.exe`, `netstumblerinstaller_0_4_0.exe`, `ethereal-setup-0.10.6.exe`, `WinPcap_3_01_a.exe` on `C:\Documents and Settings\Mr. Evil\Desktop\`.
- **`UserAssist` (ROT13 decoded):** Records GUI launches from optical media `D:\Drivers\...` on `2004-08-20` (`15:05:00Z`–`15:12:54Z`) for `Anonyymizer`, `cain25b45.exe`, `FaberToys_FullSetup.exe`, `a32-19.exe`, `cute3032.exe`, `mirc612.exe`, `whois.exe`, and `123wasp_setup.exe`, followed by local runs through `2004-08-27T15:42:40Z`.

---

## 2. Windows Event Logs (`.Evt`)

- **`SecEvent.Evt` (`65,536` bytes):** **0 parsed records** (Security auditing disabled in OS configuration).
- **`SysEvent.Evt` (`65,536` bytes):** **141 parsed `LfLe` records** spanning `2004-08-19T16:58:52Z` to `2004-08-27T15:46:28Z`, documenting clean `EventLog` start (`6009`/`6005`) and stop (`6006`) events on Aug 25 (`15:22:00Z–16:22:35Z`), Aug 26 (`14:58:04Z–16:04:04Z`), and Aug 27 (`15:08:20Z–15:46:28Z`).
- **`AppEvent.Evt` (`65,536` bytes):** **40 parsed records** (`2004-08-19T22:20:40Z` to `2004-08-27T15:32:44Z`).

---

## 3. File-System Metadata (`$MFT`) & Deleted-File Recovery

- **Total `fls` entries:** `12,545` lines (`365` deleted/unallocated `*` entries, predominantly `Documents and Settings/Default User/MPC*.tmp`, `WINDOWS/system32/dllcache/*.new`, and `WINDOWS/PCHEALTH/` cache files).
- **Recycle Bin (`INFO2` + `Dc1.exe`–`Dc4.exe`):** All 4 deleted desktop setup binaries were 100% recoverable from `RECYCLER\S-1-5-21-2000478354-688789844-1708537768-1003\`:
  - `Dc1.exe`: `lalsetup250.exe`, deleted `2004-08-25T16:18:25Z`, `2,160,043` bytes (`icat` SHA-256 `efdae183...59d7daf`).
  - `Dc2.exe`: `netstumblerinstaller_0_4_0.exe`, deleted `2004-08-27T15:12:30Z`, `1,324,940` bytes (SHA-256 `f3caa479...3c6f384`).
  - `Dc3.exe`: `WinPcap_3_01_a.exe`, deleted `2004-08-27T15:15:26Z`, `442,417` bytes (`icat` SHA-256 `10bf6292...335c1`).
  - `Dc4.exe`: `ethereal-setup-0.10.6.exe`, deleted `2004-08-27T15:29:58Z`, `8,460,502` bytes (`icat` SHA-256 `8678893a...5ed50`).
- **MFT Slot Reuse Limitation:** Deleted entries such as `wizdata.dat` (old inode `10091`), `yahoo[2]` (old inode `11156`), and `txtsetup.sif` (old inode `333`) had their MFT slots reallocated to active objects (`My Documents\ARCHIVE`, `hdr_bluyel_w[1].gif`, etc.).
- **`$STANDARD_INFORMATION` vs `$FILE_NAME` Copy Semantics:** Files in `C:\My Documents\` (`NTpasslist.txt`, `PANDORA.TGZ`) show `$SI File Modified` dates in 2000–2001 earlier than `$SI Created` / `$FN Created` on `2004-08-20T15:18–15:21Z`, characteristic of copying pre-existing files from optical media (`D:`), not timestomping.

---

## 4. Prefetch, LNK Shortcuts, Browser, PCAP & Communications

- **Prefetch (`WINDOWS\Prefetch\*.pf`):** Verified execution counts and last-run UTC timestamps for `CAIN25B45.EXE` (1), `CUTE3032.EXE` (1), `LOOKATLAN.EXE` (2, `2004-08-26T15:06:14Z`), `NETSTUMBLER.EXE` (1, `2004-08-27T15:12:35Z`), `WINPCAP_3_01_A.EXE` (1, `15:15:08Z`), `ETHEREAL-SETUP-0.10.6.EXE` (1, `15:28:36Z`), `CAIN.EXE` (2, `15:33:03Z`), `ETHEREAL.EXE` (1, `15:34:54Z`), and `IEXPLORE.EXE` (18, `15:42:41Z`).
- **LNK Shortcuts (`Recent\` & `NetHood\`):**
  - `Temp on m1200 (4.12.220.254).lnk` (`\\4.12.220.254\Temp`, host `m1200`) and `yng13.lnk` (`\\4.12.220.254\Temp\yng13.bmp`, `921,654` bytes) corroborate SMB network share access on `2004-08-26T15:08:12–15:08:15Z`.
  - `keys.lnk` (`D:\Drivers\Anonyymizer\keys.txt`) and `Receipt.lnk` (`D:\Drivers\GhostWare\Receipt.rtf`) corroborate optical disc document access.
- **IE History (`index.dat`):** `MSHist012004081620040823` contains `http://edit.yahoo.com/config/id_check?.fn=Greg&.ln=Schardt&.id=mrevil2000` and Yahoo Mail Inbox (`us.f613.mail.yahoo.com`); `MSHist012004082520040826` and `MSHist012004082720040828` record installer downloads (`lalsetup250.exe`, `WinPcap_3_01_a.exe`, `ethereal-setup-0.10.6.exe`, `netstumblerinstaller_0_4_0.exe`).
- **Packet Capture (`Documents and Settings\Mr. Evil\interception`, SHA-256 `2e24e6ef...38848`):** `173,372`-byte `libpcap` v2.4 capture (`456` frames, `2004-08-27T15:36:34Z–15:40:26Z`) recording PocketPC Hotmail webmail (`192.168.254.2` -> `207.68.174.248:80`, `findme69@hotmail.com` sending `"Hey, This is Mr Evil"` / `"Hi. Call me"` to `rudy@hotmail.com`).
- **mIRC Logs (`Program Files\mIRC\logs\*.log`):** 12 session logs from `2004-08-20` linking nicknames `mrevil` / `mrevilrulez` with zero DCC file transfers observed.
- **Cain & Look@LAN Data Files:** `Program Files\Cain\*.LST` files are `0` bytes; `LookAtLAN\hostlist.dat` is `4` bytes.
- **Cloud Synchronization:** No Dropbox, OneDrive, or Google Drive artifacts exist (consistent with the 2004 OS era).
