# Comparative Forensic Tool Analysis (Phase P11)

**Investigation ID:** `INV-2026-001`  
**Evidence ID:** `EVID-001` (`4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`)  

---

## 1. Scope & Execution Disclosure

- **Autopsy `4.23.1`** was **executed** directly against `evidence/original/4Dell Latitude CPi.E01` (`Case: CorporateBreach_INV-2026-001` at `D:\AutopsyCases\`).
- **The Sleuth Kit (`4.12.1`) + `ewf-tools (20140814)` + Python Forensic Parsers (`regipy`, `LnkParse3`, `breachtrace`)** were **executed** read-only against the same `.E01/.E02` container.
- **Exterro FTK Imager** was **not installed** (Exterro portal requires a business email for download); its column reflects **`Not tested`** (`Documented capability only`).

---

## 2. Evaluation Matrix

| Evaluation Area | FTK Imager | Autopsy `4.23.1` (Actual Execution) | Sleuth Kit `4.12.1` + `ewf-tools` + Python (Actual Execution) |
|---|---|---|---|
| **Evidence loading** | `Not tested` (Doc only) | **`Experimentally verified`** — Loaded `4Dell Latitude CPi.E01/.E02` (`4,871,301,120` B) as Disk Image (`Canada/Central`). | **`Experimentally verified`** — `ewfinfo`, `mmls`, `fsstat` read `.E01/.E02` directly via `libewf2`. |
| **Image verification** | `Not tested` (Doc only) | **`Experimentally verified`** — `Data Source Integrity 4.23.1` executed during Ingest Job `0`. | **`Experimentally verified`** — `ewfverify 20140814` verified MD5 `aee4fcd9301c03b3b054623ca261959a` (`SUCCESS`); `breachtrace verify` validated SHA-256. |
| **Filesystem browsing** | `Not tested` (Doc only) | **`Experimentally verified`** — Enumerated `26,191`+ allocated/carved/virtual file rows in `tsk_files`. | **`Experimentally verified`** — `fls -r -p -o 63` enumerated `12,545` NTFS entries. |
| **Deleted-file identification** | `Not tested` (Doc only) | **`Experimentally verified`** — `Deleted Files` view + `PhotoRec Carver 7.0` populated unallocated/deleted entries. | **`Experimentally verified`** — Identified `365` `(*)` entries, `INFO2`, and `RECYCLER Dc1–Dc4`. |
| **Deleted-file recovery** | `Not tested` (Doc only) | **`Partially verified`** — Deleted items indexed in `autopsy.db`; manual GUI export not required after `icat` recovery. | **`Experimentally verified`** — `icat -r` recovered `Dc1–Dc4` intact; `istat` proved MFT reuse on `10091`/`11156`. |
| **Keyword searching** | `Not tested` (Doc only) | **`Not tested` (Skipped in ingest)** — `Keyword Lists` dialog confirmed `Files Indexed: 0` because `Keyword Search` was omitted from Ingest Job `0`. | **`Partially verified`** — Path search on `fls_full_listing.txt` and regex inspection over IE/mIRC/PCAP artifacts. |
| **Registry artifact analysis** | `Not tested` (Doc only) | **`Experimentally verified`** — `Recent Activity` parsed `81` Run Programs, `51` Shell Bags, `32` Installed Programs, `1` OS Info. | **`Experimentally verified`** — `regipy` parsed `SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT` (`TypedURLs`, `UserAssist`, `TimeZoneInformation`). |
| **Browser artifacts** | `Not tested` (Doc only) | **`Experimentally verified`** — Extracted `887` Web History, `24` Web Cookies, `6` Bookmarks, `4` Google searches (`who am i`, `what is my ip`). | **`Experimentally verified`** — Extracted IE5 `index.dat` & `MSHist*` URLs including Yahoo registration `fn=Greg&ln=Schardt&id=mrevil2000`. |
| **USB / device artifacts** | `Not tested` (Doc only) | **`Experimentally verified`** — Flagged `USB Device Attached (1)`: `ROOT_HUB` (`4&15736a3f&0`) at `15:08:10 UTC`, requiring analyst triage to rule out USB storage. | **`Experimentally verified`** — Confirmed `USBSTOR` absent, `TOSHIBA CD-ROM D:`, and `Compaq WL110` PCMCIA (`setupapi.log`). |
| **Timeline support** | `Not tested` (Doc only) | **`Experimentally verified`** — Interactive `Timeline - Editor` (`16-Dec-1989` to `27-Aug-2004, 9:16:34 pm IST`) showing 2004 spike. | **`Experimentally verified`** — `breachtrace timeline` normalized `27` corroborated UTC events + `matplotlib` chart. |
| **Hash verification** | `Not tested` (Doc only) | **`Experimentally verified`** — `Hash Lookup` & `Data Source Integrity` modules ran cleanly. | **`Experimentally verified`** — Streaming SHA-256/MD5 via `breachtrace` across segments & `32` inventoried items. |
| **Reporting** | `Not tested` (Doc only) | **`Documented capability only`** — `Generate Report` toolbar present (HTML/Excel/PDF), not exported from GUI. | **`Experimentally verified`** — `breachtrace report` + `reportlab` 5-page PDF + `python-docx` DOCX. |
| **Usability** | Fast triage viewer (requires Windows install & business email download) | Intuitive case GUI, automated Blackboard correlation (`887` web hits, `51` shell bags), ~4 min ingest, high RAM (~1.27 GB) + Solr overhead; heuristic flags (`TSK_EMAIL_MSG` from 1992, `ROOT_HUB` as USB) require manual validation. | Ultra-lightweight, scriptable, deterministic; reveals low-level `$SI` vs `$FN` and `interception.pcap` details Autopsy's default ingest did not parse (`Email Parser` missed raw HTTP PCAP). |
| **Limitations** | Proprietary; no automated ingest | Missed `interception.pcap` Hotmail POST; flagged archived 1992 email as `TSK_EMAIL_MSG`; `EFE` threw `DATAERROR` on 1 archive. | Requires separate parsers and manual correlation; no built-in interactive GUI timeline. |
