import argparse
import json
import os
from pathlib import Path

from context import PCAPContext
from collector import PCAPCollector
from merger import PCAPMerger
from extractors import EXTRACTOR_MAP
from config import PLUGIN_FILE, DEFAULT_OUTPUT_DIR


def main():
    parser = argparse.ArgumentParser(
        description="PCAP Network Traffic Forensic Extractor"
    )

    parser.add_argument(
        "pcap",
        help="Path to network capture file (.pcap / .pcapng)"
    )

    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Output directory for PCAP extraction results"
    )

    args = parser.parse_args()

    print("=" * 60)
    print("PCAP Network Traffic Artifact Extraction")
    print("=" * 60)

    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"[!] Error: PCAP file not found: {pcap_path}")
        return

    context = PCAPContext(pcap_path, args.output)
    collector = PCAPCollector()

    # Load enabled plugins from plugins.json
    plugins = {}
    if PLUGIN_FILE.exists():
        with open(PLUGIN_FILE, "r", encoding="utf-8") as f:
            plugins = json.load(f)

    active_extractors = []

    for name, enabled in plugins.items():
        if not enabled:
            continue

        extractor_class = EXTRACTOR_MAP.get(name)
        if not extractor_class:
            print(f"[!] Unknown plugin: {name}")
            continue

        try:
            extractor = extractor_class(context)
            print(f"[STARTED] {name}", flush=True)
        except Exception as e:
            result = {
                "artifact": name,
                "status": "FAILED",
                "count": 0,
                "message": str(e)
            }
            collector.add(result)
            print(f"[FAILED] {name}: {e}", flush=True)
            continue

        active_extractors.append((name, extractor))

    extractor_errors = {}
    packet_count = 0
    scan_error = None

    try:
        for packet in context.iter_packets():
            packet_count += 1
            for name, extractor in active_extractors:
                if name in extractor_errors:
                    continue
                try:
                    extractor.process_packet(packet)
                except Exception as e:
                    extractor_errors[name] = str(e)

            if packet_count % 100000 == 0:
                print(f"[PROGRESS] Processed {packet_count:,} packets", flush=True)
    except Exception as e:
        scan_error = str(e)

    for name, extractor in active_extractors:
        if scan_error:
            result = {
                "artifact": name,
                "status": "FAILED",
                "count": 0,
                "message": f"Error reading PCAP: {scan_error}"
            }
        elif name in extractor_errors:
            result = {
                "artifact": name,
                "status": "FAILED",
                "count": 0,
                "message": extractor_errors[name]
            }
        else:
            try:
                result = extractor.get_result()
            except Exception as e:
                result = {
                    "artifact": name,
                    "status": "FAILED",
                    "count": 0,
                    "message": str(e)
                }

        collector.add(result)
        print(
            f"[{result['status']}] {result['artifact']}: {result['message']}",
            flush=True
        )

    summary = collector.summary()
    summary_file = PCAPMerger.write(summary, args.output)

    print(f"\nPCAP Summary written to: {summary_file}")
    print("PCAP Extraction Complete.")


if __name__ == "__main__":
    main()
