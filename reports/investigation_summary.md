# BreachTrace Forensic Summary

## Evidence Identification

- **Evidence ID:** `EVID-001`
- **Dataset:** NIST CFReDS Hacking Case (4Dell Latitude CPi)
- **Image Filename:** `N/A`
- **SHA-256:** `N/A`
- **Integrity Status:** N/A

## Timeline Events (27)

| Event ID | Timestamp (UTC) | Event Type | User | Artifact / Path | Source Tool | Confidence |
|---|---|---|---|---|---|---|
| EVT-001 | 2004-08-19T16:58:52Z | SystemEvent | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-002 | 2004-08-19T22:48:27Z | OSInstalled | Greg Schardt | `WINDOWS/system32/config/software` | regipy | Confirmed observation |
| EVT-003 | 2004-08-20T15:05:00Z | ProgramExecuted | Mr. Evil | `Documents and Settings/Mr. Evil/NTUSER.DAT` | regipy | Corroborated finding |
| EVT-004 | 2004-08-20T15:05:52Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/CAIN25B45.EXE-056F3A6E.pf` | Python PF + regipy | Corroborated finding |
| EVT-005 | 2004-08-20T15:08:37Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/CUTE3032.EXE-1F409A25.pf` | Python PF + regipy | Corroborated finding |
| EVT-006 | 2004-08-20T15:18:14Z | FileCopied | Mr. Evil | `My Documents/COMMANDS/NTpasslist.txt` | SleuthKit istat | Confirmed observation |
| EVT-007 | 2004-08-20T15:21:07Z | FileCopied | Mr. Evil | `My Documents/NOVELL/Pandora (use under Linux)/PANDORA.TGZ` | SleuthKit istat | Confirmed observation |
| EVT-008 | 2004-08-20T15:21:27Z | DeviceActivity | Mr. Evil | `NTUSER.DAT\MountPoints2\{aa630441-...}` | regipy | Corroborated finding |
| EVT-009 | 2004-08-20T15:30:18Z | ChatSession | mrevil | `Program Files/mIRC/logs/#evilfork.EFnet.log` | Text parser | Confirmed observation |
| EVT-010 | 2004-08-20T21:13:23Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/MSIMN.EXE-38BA891D.pf` | Python PF + regipy | Corroborated finding |
| EVT-011 | 2004-08-25T15:22:00Z | SystemBoot | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-012 | 2004-08-25T15:51:24Z | FileDownloaded | Mr. Evil | `C:\Documents and Settings\Mr. Evil\Desktop\lalsetup250.exe` | SleuthKit istat | Corroborated finding |
| EVT-013 | 2004-08-25T16:18:25Z | FileDeleted | Mr. Evil | `RECYCLER/.../Dc1.exe` | Python INFO2 + istat | Confirmed observation |
| EVT-014 | 2004-08-25T16:22:35Z | SystemShutdown | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-015 | 2004-08-26T14:58:04Z | SystemBoot | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-016 | 2004-08-26T15:06:14Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/LOOKATLAN.EXE-1F991DD9.pf` | Python PF parser | Confirmed observation |
| EVT-017 | 2004-08-26T15:08:12Z | RemoteFileAccess | Mr. Evil | `Documents and Settings/Mr. Evil/Recent/yng13.lnk` | LnkParse3 + istat | Corroborated finding |
| EVT-018 | 2004-08-26T16:04:04Z | SystemShutdown | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-019 | 2004-08-27T15:08:20Z | SystemBoot | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |
| EVT-020 | 2004-08-27T15:12:30Z | FileDeleted | Mr. Evil | `RECYCLER/.../Dc2.exe` | Python INFO2 + PF | Corroborated finding |
| EVT-021 | 2004-08-27T15:15:26Z | FileDeleted | Mr. Evil | `RECYCLER/.../Dc3.exe` | Python INFO2 + PF | Corroborated finding |
| EVT-022 | 2004-08-27T15:31:18Z | DeviceInstalled | SYSTEM | `WINDOWS/setupapi.log` | Text + regipy | Corroborated finding |
| EVT-023 | 2004-08-27T15:33:03Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/CAIN.EXE-23D61279.pf` | Python PF + istat | Corroborated finding |
| EVT-024 | 2004-08-27T15:34:54Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/ETHEREAL.EXE-1C148EEF.pf` | Python PF parser | Corroborated finding |
| EVT-025 | 2004-08-27T15:36:34Z | PacketCapture | Mr. Evil | `Documents and Settings/Mr. Evil/interception` | Python PCAP parser | Confirmed observation |
| EVT-026 | 2004-08-27T15:42:41Z | ProgramExecuted | Mr. Evil | `WINDOWS/Prefetch/IEXPLORE.EXE-27122324.pf` | Python PF + regipy | Corroborated finding |
| EVT-027 | 2004-08-27T15:46:28Z | SystemShutdown | SYSTEM | `WINDOWS/system32/config/SysEvent.Evt` | Python EVT parser | Confirmed observation |

## Correlated Findings (10)

| Finding ID | Hypothesis | Artifact | Source Tool | Confidence | Observation |
|---|---|---|---|---|---|
| F-001 | H1: Sensitive/policy-relevant files | Security toolkits & wordlists | SleuthKit fls/icat | Confirmed observation | Password wordlists, cracking tools (pwdump, john, brutus), and Novell archives (PANDORA.TGZ, SHELLUP.ZIP) present on disk |
| F-002 | H1/H2: Network traffic interception | PCAP capture & Ethereal config | SleuthKit icat + Python PCAP parser | Corroborated finding | 456-packet libpcap file captured 15:36:34Z-15:40:26Z containing PocketPC Hotmail traffic (192.168.254.2, findme69@hotmail.com, rudy@hotmail.com) |
| F-003 | H2: User profile attribution | Registry + IE History + mIRC | regipy + Python | Corroborated finding | RegisteredOwner='Greg Schardt'; Yahoo URL records fn=Greg, ln=Schardt, id=mrevil2000; local account 'Mr. Evil'; mIRC nick 'mrevil' |
| F-004 | H3: USB storage usage (Negative) | SYSTEM Registry & setupapi.log | regipy + text inspection | Not identified | Enum\USBSTOR and STORAGE\RemovableMedia absent; Enum\USB contains only ROOT_HUB; setupapi.log has no USB mass storage |
| F-005 | H3: Optical CD-ROM & PCMCIA usage | MountedDevices, MountPoints2, setupapi.log, LNK | regipy + LnkParse3 | Corroborated finding | D: mapped to TOSHIBA CD-ROM XM-1902B; installers and keys.txt/Receipt.rtf executed from D:\Drivers\; Compaq WL110 PCMCIA installed 2004-08-27T15:31:18Z |
| F-006 | H4: Remote host SMB/HTTP/FTP access | TypedURLs, LNKs, NetHood, index.dat | regipy + LnkParse3 | Corroborated finding | Remote host 4.12.220.254 (m1200) accessed via HTTP, FTP, and SMB share \\4.12.220.254\Temp\yng13.bmp (921,654 bytes) |
| F-007 | H4: FTP client & credential logs | CuteFTP & Cain logs | SleuthKit icat + Python | Not identified | CuteFTP installed (CUTE3032.EXE) with no cutftp32.exe Prefetch execution and only default site templates; Cain *.LST files are 0 bytes |
| F-008 | H4: Webmail & IRC communications | IE History, PCAP, mIRC logs | Python binary/text parser | Confirmed observation | Yahoo Mail Inbox accessed in IE history; 12 mIRC logs recorded (2004-08-20); Hotmail PocketPC POST intercepted |
| F-009 | H5: Recycle Bin deletions | INFO2 & Dc1-Dc4 executables | SleuthKit icat + Python INFO2 parser | Confirmed observation | 4 installers (lalsetup250.exe, netstumbler, WinPcap, ethereal-setup) deleted 18-82s after execution; all 4 payloads intact in RECYCLER |
| F-010 | H5: Unallocated / overwritten MFT slots | Deleted MFT entries | SleuthKit fls/istat | Confirmed observation | 365 deleted MFT entries exist (mostly MPC*.tmp and dllcache/*.new); tested user-area deleted entries had MFT records reallocated |
