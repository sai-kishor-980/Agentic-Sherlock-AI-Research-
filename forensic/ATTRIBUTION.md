# Forensic Extraction Attribution & Licensing

The extraction core in `sherlock_forensic/prot1_core/` and `vendor/volatility3/` integrates and adapts validated modules from the sibling `prot1-main/` forensic extraction repository without modifying the original `prot1-main/` workspace.

## Integrated Components

1. **`prot1-main/artifact_extraction/`** -> `forensic/sherlock_forensic/prot1_core/`
   - Disk image readers (`pytsk3`, `pyewf`), partition/filesystem traversal, user discovery
   - Disk artifact extractors & analyzers (`browser`, `email`, `eventlogs`, `jumplist`, `lnk`, `mft`, `prefetch`, `recyclebin`, `registry`)
   - PCAP/PCAPNG streaming extractors (`dns`, `http`, `tls`, `ip_stats`, `file`) via `scapy`
   - Memory plugin orchestrator, collector, and merger
2. **`prot1-main/tools/volatility3/`** -> `forensic/vendor/volatility3/`
   - Licensed under the **Volatility Software License Version 1.0 (VSL v1.0)**.
   - Original `LICENSE.txt`, copyright notices, and symbol tables are preserved unmodified in `forensic/vendor/volatility3/LICENSE.txt`.

