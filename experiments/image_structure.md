# Forensic Image Structure & Filesystem Analysis (Phase P3)

**Evidence ID:** `EVID-001`  
**Image Files:** `4Dell Latitude CPi.E01` + `4Dell Latitude CPi.E02`  
**Container Format:** EnCase 4 Expert Witness Format (EWF), `deflate` compression, 64 sectors/chunk  

---

## 1. EWF Container Metadata (`ewfinfo 20140814`)

| Field | Observed Value |
|---|---|
| **Case Number** | `Greg Schardt` |
| **Description** | `Dell Latitude CPi` |
| **Examiner Name (Original Acquisition)** | `Shane Robinson` |
| **Evidence Number** | `1 of 1` |
| **Notes** | `sn# VLQLW  hdsn# RQQF7429` |
| **Original Acquisition Date** | `Wed Sep 22 14:06:04 2004` |
| **Acquisition Software** | EnCase `4.19a` on `Windows XP` |
| **Media Type** | Fixed disk (physical) |
| **Sector Size** | 512 bytes |
| **Total Sectors** | `9,514,260` |
| **Logical Media Size** | `4.5 GiB` (`4,871,301,120` bytes) |
| **Stored EWF MD5 Digest** | `aee4fcd9301c03b3b054623ca261959a` |

---

## 2. Partition Table (`mmls`, Sleuth Kit `4.12.1`)

- **Partition Scheme:** DOS / MBR (`Offset Sector: 0`, 512-byte sectors)

| Slot | Start Sector | End Sector | Length (Sectors) | Description |
|---|---|---|---|---|
| `000: Meta` | `0` | `0` | `1` | Primary Table (`#0`) |
| `001: -------` | `0` | `62` | `63` | Unallocated (MBR track) |
| `002: 000:000` | `63` | `9,510,479` | `9,510,417` | **NTFS / exFAT (`0x07`) — Primary OS Partition** |
| `003: -------` | `9,510,480` | `9,514,259` | `3,780` | Unallocated trailing space |

---

## 3. NTFS Volume Parameters (`fsstat -o 63`)

| Parameter | Observed Value |
|---|---|
| **File System Type** | NTFS (OEM Name: `NTFS    `) |
| **OS Version** | Windows XP |
| **Volume Serial Number** | `B26CB1CE6CB18D9B` |
| **Sector Size** | 512 bytes |
| **Cluster Size** | 512 bytes (1 sector/cluster) |
| **Total Cluster / Sector Range** | `0 – 9,510,415` |
| **First Cluster of `$MFT`** | `2,097,152` |
| **First Cluster of `$MFTMirr`** | `4,755,208` |
| **MFT Entry Size** | 1,024 bytes |
| **Index Record Size** | 4,096 bytes |
| **MFT Entry Range** | `0 – 12,305` (12,306 MFT records total) |
| **Root Directory MFT Address** | `5` |

---

## 4. Time-Zone Assumption Policy

- Filesystem `$MFT` (`$STANDARD_INFORMATION` and `$FILE_NAME`) timestamps on NTFS are stored natively in **UTC** (64-bit Windows FILETIME).
- Local display conversion and interpretation of Registry/Event Log/Browser local timestamps are deferred until `SYSTEM\ControlSet001\Control\TimeZoneInformation` is extracted and verified in Phase P6.
