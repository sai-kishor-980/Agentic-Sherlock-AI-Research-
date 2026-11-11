# Extraction Reuse Report & Integration Plan (`prot1-main`)

## 1. Source Inspection Summary

Inspected all modules in `../prot1-main/` (`run_full_suite.py`, `requirements.txt`, `artifact_extraction/plugin_manager/*`, `artifact_extraction/disk_image/*`, `artifact_extraction/memory/*`, `artifact_extraction/pcap/*`, and `tools/volatility3/`).

`prot1-main` provides genuine, deterministic forensic parsers—not stubs. However, it was structured as standalone CLI scripts with cross-module `sys.path` hacks, missing provenance metadata, unconditional `"SUCCESS"` adapter returns, and uneven support across some sub-artifacts.

---

## 2. Capability Matrix (Verified Against Actual Code)

| Domain | Format / Artifact | `prot1-main` Module | Verified Implementation | Observed Limitations & Required Hardening |
|---|---|---|---|---|
| **Disk Containers** | `.e01`, `.ex01`, `.raw`, `.img`, `.dd`, `.001`, `.bin` | `disk_image/core/image_reader/*`, `partition_extractor.py`, `filesystem.py`, `user_discovery.py` | Real `pyewf` + `pytsk3` volume/filesystem traversal | Uses `sys.path` relative imports (`from path_debug import ...`); ignores non-Windows partitions (`/Windows` check). Must wrap in clean package imports and emit source offsets/hashes. |
| **Network** | `.pcap`, `.pcapng` | `pcap/context.py`, `pcap/extractors/{dns,http,tls,ip_stats,file}_extractor.py` | Real `scapy.utils.PcapReader` streaming; extracts DNS queries (+ Shannon entropy DGA flag), HTTP methods/hosts/URIs/UA, TLS ClientHello SNI, IP conversation stats, HTTP 200 payload carving | Does not capture per-packet timestamps, TCP stream reassembly, or SMB/SMTP/IMAP payloads; `PCAPAdapter` drops `capture_output`. Must preserve packet timestamps (`pkt.time`), compute SHA-256 of carved payloads, and emit normalized provenance. |
| **Memory** | `.mem`, `.dmp`, `.vmem`, memory `.raw` | `memory/plugin_orchestrator.py`, `collector.py`, `merger.py`, `tools/volatility3/vol.py` | Real Volatility 3 CLI execution with JSON renderer + Windows file lock (`MAX_WORKERS=1`) | `memory/plugins.json` currently has **`"network": []`** (so `netscan`/`netstat` are skipped!). Subprocess locks `MAX_WORKERS=1` globally via `LOG_DIR/volatility_plugins.lock`. Needs optional `windows.netscan` / `windows.netstat` enablement, per-case temp lock/output, and `Volatility Software License v1.0` attribution preserved. |
| **Disk: Browser** | Chrome, Edge, Brave, Opera (`History`, `Cookies`, `Web Data`), Firefox (`places.sqlite`, `cookies.sqlite`) | `disk_image/extractors/browser/extractor.py`, `analyzers/browser/analyzer.py` | Real SQLite copies + WebKit/PRTime ISO timestamp conversion | Copies SQLite DBs to temp; solid extraction. Wrap with `evidence_id` and source file hash/path provenance. |
| **Disk: Event Logs** | `.evtx` | `disk_image/extractors/eventlog/extractor.py`, `analyzers/eventlogs/analyzer.py` | Real `python-evtx` XML parsing for Logons (`4624`, `4625`, `4672`, `4634`), Process Create (`4688`, Sysmon `1`), Service Install (`7045`), PowerShell (`4104`), RDP (`21`, `22`, `25`) | Only extracts the 5 target event sets (other EVTX IDs are counted in `event_id_counter` but not emitted as records). Must document scope & emit `record_id` / `computer` / full EventData for provenance. |
| **Disk: Registry** | `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`, `Amcache.hve`, `NTUSER.DAT`, `UsrClass.dat` | `disk_image/extractors/registry/extractor.py`, `analyzers/registry/analyzer.py` | Real `regipy` parsing of Installed Software (`SOFTWARE`), USB Devices (`SYSTEM`), Run Keys (`NTUSER.DAT` + `SOFTWARE`), Recent Docs (`NTUSER.DAT`) | `RegistryAnalyzer` matches `*_NTUSER.DAT` only (misses standalone `NTUSER.DAT` uploads); `SAM`/`SECURITY`/`Amcache.hve`/`UsrClass.dat` hives are extracted from disk images but **not parsed** by `RegistryAnalyzer`. Must fix standalone `NTUSER.DAT` matching and explicitly disclose unparsed hives as limitations rather than claiming complete hive coverage. |
| **Disk: LNK** | `.lnk` | `disk_image/extractors/lnk/extractor.py`, `analyzers/lnk/analyzer.py` | Real `LnkParse3` binary shortcut parser | Solid. Add source SHA-256 and normalized timestamps/target paths. |
| **Disk: Prefetch** | `.pf` | `disk_image/extractors/prefetch/extractor.py`, `analyzers/prefetch/analyzer.py` | Pure-Python `.pf` parser (versions `17`, `23`, `26`, `30`, `31`); explicitly detects compressed Win10/11 MAM `.pf` files without corrupting output | Compressed `.pf` (`MAM\x04`) are detected and flagged as `compressed=True` / limitation unless decompressed (`RtlDecompressBuffer` / Python LZ77/Xpress). Must preserve this honest limitation reporting. |
| **Disk: MFT** | `$MFT`, `.mft` | `disk_image/extractors/mft/extractor.py`, `analyzers/mft/analyzer.py` | Lightweight 1024-byte `FILE` signature validation and active/inactive record count | **Does not parse NTFS attributes (`$STANDARD_INFORMATION`, `$FILE_NAME`, `$DATA`) or reconstruct file paths.** Must report structural-only limitation accurately. |
| **Disk: Jump Lists** | `.automaticDestinations-ms`, `.customDestinations-ms` | `disk_image/extractors/jumplist/extractor.py`, `analyzers/jumplist/analyzer.py` | `olefile` inspection + `DestList` detection for automatic; identification for custom | **Does not decode `DestList` entry rows or embedded LNK streams.** Must report this limitation accurately. |
| **Disk: Recycle Bin** | `$Recycle.Bin` (`$I*`, `$R*`) | `disk_image/extractors/recyclebin/extractor.py`, `analyzers/recyclebin/analyzer.py` | Real binary `$I` version 1 & 2 metadata parser (size, deletion FILETIME, original path) + `$R` pairing | Solid. Add `$R` SHA-256 computation. |
| **Phishing / Email** | `.eml`, `.msg`, `.mbox`, `.zip` archives; `.pst`/`.ost` detected | `disk_image/extractors/email/extractor.py`, `analyzers/email/analyzer.py` | Real `email` stdlib + `extract-msg` + `mailbox.mbox` + zip extraction | **Gaps for phishing triage:** truncates `body_preview` at 1000 chars, skips HTML-only email bodies, omits `Reply-To`, `Return-Path`, `Received` hop chain, `Authentication-Results` (`SPF`/`DKIM`/`DMARC`), embedded URLs, and attachment SHA-256 hashes. `.pst`/`.ost` are explicitly unsupported. Must augment cleanly in `Agentic-Sherlock-AI/forensic/` while reusing the EML/MSG/MBOX core. |

---

## 3. Integration Strategy

1. **Zero Coupling to `../prot1-main` Runtime Path:** We vendor/adapt the validated extraction modules into `Agentic-Sherlock-AI/forensic/sherlock_forensic/` as a clean installable/importable Python package (`sherlock_forensic`), preserving original class docstrings, attribution to `prot1-main`, and `tools/volatility3/LICENSE.txt` (Volatility Software License v1.0).
2. **Evidence Custody Separation:** Extraction **never** operates on the original immutable evidence blob (`storage/evidence/<case_id>/original/`). Workers create an isolated, SHA-256-verified working copy (`storage/workspaces/<case_id>/<job_id>/working/`) before running any extractor.
3. **Common Normalized Artifact Schema:** Every extracted item is wrapped in a `NormalizedArtifact` record carrying:
   - `evidence_id`, `source_filename`, `source_sha256`
   - `source_locator` (offset, partition sector, EVTX `RecordID`, registry key path, packet index, or ZIP/MBOX entry index)
   - `extraction_tool`, `extractor_version`, `extraction_timestamp`
   - `extraction_status` (`COMPLETED`, `COMPLETED_WITH_LIMITATIONS`, `FAILED`, `NOT_IN_SCOPE`, `INSUFFICIENT_EVIDENCE`)
   - `limitations` (explicit list of parser/scope constraints, e.g., compressed Prefetch, unparsed PST/OST, structural-only `$MFT`)
4. **Honest Status Propagation:** Replace `prot1-main` adapter behavior that hardcoded `"status": "SUCCESS"`; propagate actual parser states (`NO_DATA`, `PARSER_UNAVAILABLE`, `FAILED`, `PARTIAL`) into job and artifact states.

