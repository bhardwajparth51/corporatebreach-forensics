# Timeline Reconstruction & Normalization Analysis (Phase P8)

**Investigation ID:** `INV-2026-001`  
**Timeline Artifact:** `experiments/results/timeline.csv` (`27` verified events, `2004-08-19` to `2004-08-27`)  

---

## 1. Time-Zone Verification & Normalization Rules

- **Authoritative System Time Zone (`SYSTEM\ControlSet001\Control\TimeZoneInformation`):**
  - `StandardName`: `Central Standard Time` (`Bias = 360` min)
  - `DaylightName`: `Central Daylight Time`
  - `ActiveTimeBias`: `300` min (**UTC-05:00 CDT**, applicable in August 2004)
- **Native UTC Sources (No Offset Shift Required):**
  - NTFS `$MFT` (`$STANDARD_INFORMATION` and `$FILE_NAME` FILETIME)
  - Windows Registry `LastWrite` timestamps and `NTUSER.DAT\UserAssist`
  - Windows XP `SCCA` Prefetch last-execution FILETIME
  - Recycle Bin `INFO2` deletion FILETIME and `.lnk` header FILETIME
  - Windows Event Log `.Evt` (`TimeGenerated` UNIX epoch) and `libpcap` packet timestamps
- **Local-Time Sources Normalized by `+05:00` to UTC:**
  - `WINDOWS\setupapi.log` (`2004/08/27 10:31:18` CDT -> `2004-08-27T15:31:18Z`, matching `SysEvent.Evt` and Prefetch sequence within seconds!)
  - `Program Files\mIRC\logs\*.log` (`Fri Aug 20 10:30:18 2004` CDT -> `2004-08-20T15:30:18Z`, matching concurrent `UserAssist` `D:\Drivers\...` session!)

---

## 2. Reconstructed Chronological Phases

1. **Baseline Setup (`2004-08-19 22:48Z–23:04Z`):** Windows XP Build 2600 installed (`RegisteredOwner = Greg Schardt`), `Mr. Evil` profile initialized with `C:` and `D:` mount points (`EVT-001`, `EVT-002`).
2. **Tool Installation from Optical Media & IRC (`2004-08-20 15:05Z–21:13Z`):** Eight tool installers launched from `D:\Drivers\...`; `My Documents\` wordlists (`NTpasslist.txt`) and archives (`PANDORA.TGZ`) copied from CD-ROM preserving 2000–2001 `$SI` modified dates (`EVT-003`–`EVT-007`); mIRC IRC sessions logged under `<mrevil>` / `<mrevilrulez>` (`EVT-008`); Outlook Express opened once (`EVT-009`).
3. **Look@LAN Download & Cleanup (`2004-08-25 15:22Z–16:22Z`):** System boot (`EVT-010`), `lalsetup250.exe` downloaded (`EVT-011`) and moved to Recycle Bin `Dc1.exe` at `16:18:25Z` (`EVT-012`), shutdown at `16:22:35Z` (`EVT-013`).
4. **Remote Share & Scanner Execution (`2004-08-26 14:58Z–16:04Z`):** Boot (`EVT-014`), `TELNET.EXE` and `LOOKATLAN.EXE` executed (`EVT-015`), remote share `\\4.12.220.254\Temp\yng13.bmp` accessed (`EVT-016`), shutdown (`EVT-017`).
5. **Wireless Setup, Sniffing & Final Shutdown (`2004-08-27 15:08Z–15:46Z`):** Boot (`EVT-018`); `NetStumbler`, `WinPcap`, and `Ethereal` installed and installers recycled 18–82s later (`EVT-019`–`EVT-021`); `Compaq WL110` PCMCIA card installed (`15:31:18Z`, `EVT-022`); `CAIN.EXE` (`15:33:03Z`, `EVT-023`) and `ETHEREAL.EXE` (`15:34:54Z`, `EVT-024`) launched; `456`-packet `interception` captured (`15:36:34Z–15:40:26Z`, `EVT-025`); final IE run (`15:42:41Z`, `EVT-026`) and clean shutdown (`15:46:28Z`, `EVT-027`).

---

## 3. Uncertainties & Excluded Timestamps

- Windows `SecEvent.Evt` contained `0` records, so exact interactive user logon/logoff events are unavailable.
- `UserAssist` and `Prefetch` preserve only the **most recent** execution timestamp per binary (earlier runs in multi-run items such as `IEXPLORE.EXE` x18 or `CAIN.EXE` x2 are unrecoverable).
- Visualization saved to [`reports/figures/investigation_timeline.png`](../reports/figures/investigation_timeline.png).
