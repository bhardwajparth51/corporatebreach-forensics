# Data Leakage Investigation Assessment (Phase P7)

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001`  

---

## 1. Pathway-by-Pathway Assessment

### Pathway 1 — External USB / Removable Storage Exfiltration (H3, H4)
- **Evidence Identified:** None for USB storage. `SYSTEM\ControlSet001\Enum\USBSTOR` and `STORAGE\RemovableMedia` are absent; `Enum\USB` contains only `ROOT_HUB`. Fixed disk `C:` and optical CD-ROM `D:` (`TOSHIBA CD-ROM XM-1902B`) are confirmed in `MountedDevices` and `MountPoints2`.
- **Alternative Explanation:** Software and wordlists (`D:\Drivers\...`) were read *inbound* from an optical CD-ROM, not written outbound to USB flash media.
- **Assessment:** **Not identified (Negative finding for USB storage).** No evidence of USB-based data exfiltration was found in `EVID-001`.

### Pathway 2 — FTP / Network Share Transfer (`CuteFTP` & `4.12.220.254`) (H4)
- **Evidence Identified:** `CUTE3032.EXE` ran once (`2004-08-20T15:08:37Z`, installing CuteFTP); `TypedURLs`, `History.IE5/index.dat`, `NetHood`, and `Recent\*.lnk` corroborate access to remote host `m1200` (`4.12.220.254`) via `http://4.12.220.254/temp/`, `ftp://4.12.220.254/temp`, and SMB share `\\4.12.220.254\Temp\yng13.bmp` (`921,654` bytes).
- **Evidence Not Identified:** `cutftp32.exe` has no Prefetch execution file; `smdata.dat`/`wizdata.dat` contain only default wizard templates; no outbound staging archive of corporate files was identified.
- **Alternative Explanation:** Viewing `yng13.bmp` on a remote `Temp` share reflects inbound file browsing or casual image access rather than corporate document exfiltration.
- **Assessment:** **Circumstantial / Inconclusive for exfiltration.** Bidirectional network access to `4.12.220.254` is corroborated, but transfer of sensitive corporate data to `4.12.220.254` is not established.

### Pathway 3 — Email & Webmail Exfiltration (H4)
- **Evidence Identified:** `MSIMN.EXE` (Outlook Express) ran once (`2004-08-20T21:13:23Z`) without populating local `.dbx` mail stores; `MSHist012004081620040823/index.dat` shows Yahoo Mail Inbox views (`us.f613.mail.yahoo.com`) and registration parameters for `Greg Schardt` (`mrevil2000`); `interception.pcap` captures a PocketPC Hotmail HTTP POST (`findme69@hotmail.com` -> `rudy@hotmail.com`, body `"Hi. Call me"`).
- **Evidence Not Identified:** No corporate document attachments, outbound SMTP logs, or locally archived sent emails containing sensitive company data.
- **Assessment:** **Inconclusive / Negative for corporate document leakage.** Webmail usage occurred, but no evidence of corporate file transmission via email was identified.

### Pathway 4 — Network Sniffing & Recon Tools (H1, H2, H4)
- **Evidence Identified:** Extensive network scanning, wireless wardriving, and password-auditing tools (`Cain`, `Ethereal`, `NetStumbler`, `Look@LAN`, `My Documents\COMMANDS\`, `NOVELL\PANDORA.TGZ`) were installed and executed; `interception.pcap` (`173,372` bytes) directly proves packet sniffing of local Hotmail traffic (`192.168.254.2`).
- **Evidence Not Identified:** `Cain\*.LST` credential files are `0` bytes; `LookAtLAN\hostlist.dat` is `4` bytes; no proprietary corporate documents (financials, HR, customer PII) were present on the drive.
- **Assessment:** **Confirmed policy-relevant tool execution and packet capture; Not established as corporate data breach.**

### Pathway 5 — Cloud Storage & Deletion Concealment (H4, H5)
- **Evidence Identified:** Four downloaded installers (`lalsetup250.exe`, `netstumblerinstaller_0_4_0.exe`, `WinPcap_3_01_a.exe`, `ethereal-setup-0.10.6.exe`) were deleted to the Recycle Bin (`INFO2` + `Dc1.exe–Dc4.exe`) within 18–82 seconds of execution. No cloud-sync clients exist.
- **Alternative Explanation:** Deleting setup executables immediately after software installation while leaving the installed programs, desktop shortcuts, `My Documents` toolkits, and `interception` intact is consistent with routine desktop housekeeping rather than anti-forensic wiping.
- **Assessment:** **Deletion confirmed; malicious concealment unsupported.**

---

## 2. Overall Data Leakage Conclusion

The examined artifacts establish **hands-on installation and execution of network reconnaissance, wireless scanning, and packet-capture utilities** under profile `Mr. Evil` (corroborated to `Greg Schardt`), plus a **456-packet network interception capture** (`interception`). However, **no corporate financial/customer/proprietary documents, no USB mass-storage history, and no verified exfiltration of company data were established**. Under strict evidentiary standards, the suspected corporate data exfiltration hypothesis remains **Unsupported / Inconclusive** based on the disk image alone.
