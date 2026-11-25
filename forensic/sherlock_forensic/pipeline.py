import hashlib
import json
import shutil
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Optional

from sherlock_forensic.detector import EvidenceDetector
from sherlock_forensic.email_enrichment import enrich_email_directory
from sherlock_forensic.schemas.artifact import ExtractionReport, ExtractionStatus, NormalizedArtifact

from sherlock_forensic.prot1_core.disk_image.analyzers.browser.analyzer import BrowserAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.email.analyzer import EmailAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.eventlogs.analyzer import EventLogsAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.jumplist.analyzer import JumpListAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.lnk.analyzer import LNKAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.mft.analyzer import MFTAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.prefetch.analyzer import PrefetchAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.recyclebin.analyzer import RecycleBinAnalyzer
from sherlock_forensic.prot1_core.disk_image.analyzers.registry.analyzer import RegistryAnalyzer

from sherlock_forensic.prot1_core.disk_image.context import ExtractionContext
from sherlock_forensic.prot1_core.disk_image.core.filesystem import FileSystem
from sherlock_forensic.prot1_core.disk_image.core.image_reader.image_factory import ImageFactory
from sherlock_forensic.prot1_core.disk_image.core.partition_extractor import PartitionExtractor
from sherlock_forensic.prot1_core.disk_image.core.user_discovery import UserDiscovery
from sherlock_forensic.prot1_core.disk_image.plugin_loader import PluginLoader

from sherlock_forensic.prot1_core.pcap.context import PCAPContext
from sherlock_forensic.prot1_core.pcap.extractors import EXTRACTOR_MAP as PCAP_EXTRACTOR_MAP


EXTRACTOR_VERSION = "sherlock-forensic/0.1.0 (prot1-main-core)"


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    try:
        iso = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        dt = parsedate_to_datetime(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _load_json_if_exists(path: Path) -> Any:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


class ForensicExtractionPipeline:
    """
    Unified forensic extraction pipeline wrapping validated prot1-main extractors
    with strict working-copy isolation and normalized artifact provenance.
    """

    def extract(
        self,
        *,
        evidence_id: str,
        working_copy_path: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
        declared_type: Optional[str] = None,
    ) -> ExtractionReport:
        working_copy_path = Path(working_copy_path)
        output_root = Path(output_root)
        output_root.mkdir(parents=True, exist_ok=True)

        if not working_copy_path.exists():
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type=declared_type or "unknown",
                source_filename=source_filename,
                source_hash=source_hash,
                status="FAILED",
                errors=[f"Working copy missing: {working_copy_path}"],
                raw_output_dir=str(output_root),
            )

        ev_type = EvidenceDetector.detect(working_copy_path, declared_type=declared_type)
        if ev_type == "unknown":
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type="unknown",
                source_filename=source_filename,
                source_hash=source_hash,
                status="NOT_IN_SCOPE",
                limitations=["Unsupported or unrecognized forensic file format."],
                raw_output_dir=str(output_root),
            )

        dispatch = {
            "pcap": self._extract_pcap,
            "email": self._extract_email,
            "eventlog": self._extract_eventlog,
            "registry": self._extract_registry,
            "browser": self._extract_browser,
            "lnk": self._extract_lnk,
            "prefetch": self._extract_prefetch,
            "mft": self._extract_mft,
            "jumplist": self._extract_jumplist,
            "recyclebin": self._extract_recyclebin,
            "disk": self._extract_disk_image,
            "memory": self._extract_memory_image,
        }
        handler = dispatch.get(ev_type)
        if handler is None:
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type=ev_type,
                source_filename=source_filename,
                source_hash=source_hash,
                status="NOT_IN_SCOPE",
                limitations=[f"No extractor configured for detected type '{ev_type}'."],
                raw_output_dir=str(output_root),
            )

        return handler(
            evidence_id=evidence_id,
            working_copy=working_copy_path,
            source_filename=source_filename,
            source_hash=source_hash,
            output_root=output_root,
        )

    def _make_artifact(
        self,
        *,
        evidence_id: str,
        domain: str,
        artifact_type: str,
        source_filename: str,
        source_hash: str,
        locator: str,
        tool: str,
        status: ExtractionStatus,
        summary: str,
        payload: dict[str, Any],
        event_timestamp: Optional[datetime] = None,
        limitations: Optional[list[str]] = None,
        physical_locator: Optional[dict[str, Any]] = None,
    ) -> NormalizedArtifact:
        p = dict(payload)
        if physical_locator is not None:
            p["_physical_locator"] = physical_locator
        elif "_physical_locator" not in p:
            p["_physical_locator"] = {
                "grounding_tier": "LOGICAL_PROVENANCE_ONLY",
                "parent_sha256": source_hash,
                "record_id": locator,
                "byte_offset": None,
                "byte_length": None,
                "source_byte_sha256": None,
                "reason": "Structured forensic abstraction; logical provenance preserved.",
            }

        return NormalizedArtifact(
            evidence_id=evidence_id,
            artifact_domain=domain,  # type: ignore[arg-type]
            artifact_type=artifact_type,
            source_filename=source_filename,
            source_hash=source_hash,
            source_locator=locator,
            extraction_tool=tool,
            extractor_version=EXTRACTOR_VERSION,
            extraction_status=status,
            limitations=limitations or [],
            event_timestamp=event_timestamp,
            summary=summary,
            payload=p,
        )

    # ------------------------------------------------------------------
    # PCAP / NETWORK
    # ------------------------------------------------------------------
    def _extract_pcap(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        pcap_out = output_root / "pcap"
        ctx = PCAPContext(working_copy, pcap_out)
        extractors = {name: cls(ctx) for name, cls in PCAP_EXTRACTOR_MAP.items()}
        packet_timestamps: list[float] = []
        errors: list[str] = []
        packet_count = 0
        max_pcap_packets = 5000
        bounded_packets = False

        try:
            for pkt in ctx.iter_packets():
                packet_count += 1
                pkt_ts = float(getattr(pkt, "time", 0.0) or 0.0)
                if pkt_ts:
                    packet_timestamps.append(pkt_ts)
                for name, ext in extractors.items():
                    try:
                        ext.process_packet(pkt)
                    except Exception as exc:
                        errors.append(f"{name}: {exc}")
                if packet_count >= max_pcap_packets:
                    bounded_packets = True
                    break
        except Exception as exc:
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type="pcap",
                source_filename=source_filename,
                source_hash=source_hash,
                status="FAILED",
                errors=[f"PCAP read error: {exc}"],
                raw_output_dir=str(pcap_out),
            )

        artifacts: list[NormalizedArtifact] = []
        stats: dict[str, Any] = {"total_packets": packet_count}
        limitations = [
            "Scapy streaming parses packet headers and HTTP/1.x single-packet payloads; fragmented multi-packet TCP stream reassembly is not performed."
        ]
        if bounded_packets:
            limitations.append(
                f"Interactive packet parsing bounded to first {max_pcap_packets} frames (out of {packet_count}+ frames) to maintain forensic UI responsiveness."
            )

        first_dt = datetime.fromtimestamp(min(packet_timestamps), tz=timezone.utc) if packet_timestamps else None

        for name, ext in extractors.items():
            res = ext.get_result()
            stats[name] = {"status": res["status"], "count": res["count"]}
            data = res.get("data")
            if name == "DnsExtractor" and isinstance(data, list):
                for idx, rec in enumerate(data):
                    artifacts.append(
                        self._make_artifact(
                            evidence_id=evidence_id,
                            domain="network",
                            artifact_type="pcap_dns_query",
                            source_filename=source_filename,
                            source_hash=source_hash,
                            locator=f"pcap:dns[{idx}]",
                            tool="prot1_core.pcap.DnsExtractor",
                            status="COMPLETED_WITH_LIMITATIONS",
                            limitations=limitations,
                            event_timestamp=first_dt,
                            summary=f"DNS query {rec.get('query')} from {rec.get('src_ip')} -> answers={rec.get('answers')}",
                            payload=rec,
                        )
                    )
            elif name == "HttpExtractor" and isinstance(data, list):
                for idx, rec in enumerate(data):
                    artifacts.append(
                        self._make_artifact(
                            evidence_id=evidence_id,
                            domain="network",
                            artifact_type="pcap_http_request",
                            source_filename=source_filename,
                            source_hash=source_hash,
                            locator=f"pcap:http[{idx}]",
                            tool="prot1_core.pcap.HttpExtractor",
                            status="COMPLETED_WITH_LIMITATIONS",
                            limitations=limitations,
                            event_timestamp=first_dt,
                            summary=f"HTTP {rec.get('method')} {rec.get('full_url')} ({rec.get('src_ip')} -> {rec.get('dst_ip')})",
                            payload=rec,
                        )
                    )
            elif name == "TlsExtractor" and isinstance(data, list):
                for idx, rec in enumerate(data):
                    artifacts.append(
                        self._make_artifact(
                            evidence_id=evidence_id,
                            domain="network",
                            artifact_type="pcap_tls_sni",
                            source_filename=source_filename,
                            source_hash=source_hash,
                            locator=f"pcap:tls[{idx}]",
                            tool="prot1_core.pcap.TlsExtractor",
                            status="COMPLETED_WITH_LIMITATIONS",
                            limitations=limitations,
                            event_timestamp=first_dt,
                            summary=f"TLS ClientHello SNI={rec.get('sni_server_name')} -> {rec.get('dst_ip')}:{rec.get('dst_port')}",
                            payload=rec,
                        )
                    )
            elif name == "IpStatsExtractor" and isinstance(data, dict):
                artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="network",
                        artifact_type="pcap_ip_stats",
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator="pcap:ip_stats",
                        tool="prot1_core.pcap.IpStatsExtractor",
                        status="COMPLETED_WITH_LIMITATIONS",
                        limitations=limitations,
                        event_timestamp=first_dt,
                        summary=f"PCAP summary: {data.get('total_packets', 0)} packets across {len(data.get('conversations', []))} top conversations",
                        payload=data,
                    )
                )
            elif name == "FileExtractor" and isinstance(data, list):
                for idx, rec in enumerate(data):
                    saved = Path(rec.get("saved_path", ""))
                    if saved.exists():
                        rec["sha256"] = hashlib.sha256(saved.read_bytes()).hexdigest()
                    artifacts.append(
                        self._make_artifact(
                            evidence_id=evidence_id,
                            domain="network",
                            artifact_type="pcap_carved_file",
                            source_filename=source_filename,
                            source_hash=source_hash,
                            locator=f"pcap:carved[{idx}]",
                            tool="prot1_core.pcap.FileExtractor",
                            status="COMPLETED_WITH_LIMITATIONS",
                            limitations=limitations,
                            event_timestamp=first_dt,
                            summary=f"Carved HTTP payload {rec.get('filename')} ({rec.get('size_bytes')} bytes)",
                            payload=rec,
                        )
                    )

        (pcap_out / "normalized_network_artifacts.json").write_text(
            json.dumps([a.model_dump(mode="json") for a in artifacts], indent=2),
            encoding="utf-8",
        )
        status: ExtractionStatus = "COMPLETED_WITH_LIMITATIONS" if packet_count > 0 else "INSUFFICIENT_EVIDENCE"
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="pcap",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=limitations,
            errors=errors,
            statistics=stats,
            raw_output_dir=str(pcap_out),
        )

    # ------------------------------------------------------------------
    # EMAIL / PHISHING
    # ------------------------------------------------------------------
    def _extract_email(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        in_dir = output_root / "email_input"
        out_dir = output_root / "email_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)

        EmailAnalyzer(in_dir, out_dir).analyze()
        summary_json = _load_json_if_exists(out_dir / "email_summary.json") or {}
        err_json = _load_json_if_exists(out_dir / "email_errors.json") or []
        enriched = enrich_email_directory(in_dir)

        limitations = list(summary_json.get("analysis_notes", []))
        errors = [e.get("error", str(e)) for e in err_json]
        artifacts: list[NormalizedArtifact] = []

        for item in enriched:
            ev_dt = _parse_iso_dt(item.get("date"))
            artifacts.append(
                self._make_artifact(
                    evidence_id=evidence_id,
                    domain="email",
                    artifact_type="email_message",
                    source_filename=source_filename,
                    source_hash=source_hash,
                    locator=item["locator"],
                    tool="prot1_core.EmailAnalyzer+email_enrichment",
                    status="COMPLETED_WITH_LIMITATIONS" if limitations else "COMPLETED",
                    limitations=limitations,
                    event_timestamp=ev_dt,
                    summary=f"Email '{item.get('subject')}' From={item.get('from')} To={item.get('to')} URLs={len(item.get('urls', []))} Attachments={len(item.get('attachments', []))}",
                    payload=item,
                )
            )
            for att_idx, att in enumerate(item.get("attachments", [])):
                artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="email",
                        artifact_type="email_attachment",
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator=f"{item['locator']}:attachment[{att_idx}]",
                        tool="prot1_core.EmailAnalyzer+email_enrichment",
                        status="COMPLETED",
                        event_timestamp=ev_dt,
                        summary=f"Attachment '{att.get('filename')}' ({att.get('size_bytes')} bytes, sha256={att.get('sha256', '')[:12]}...)",
                        payload={**att, "parent_message_id": item.get("message_id"), "parent_subject": item.get("subject")},
                    )
                )

        raw_status = summary_json.get("status")
        if raw_status == "unsupported_only":
            status: ExtractionStatus = "NOT_IN_SCOPE"
        elif raw_status == "failed" and not artifacts:
            status = "FAILED"
        elif not artifacts:
            status = "INSUFFICIENT_EVIDENCE"
        elif limitations or errors:
            status = "COMPLETED_WITH_LIMITATIONS"
        else:
            status = "COMPLETED"

        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="email",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=limitations,
            errors=errors,
            statistics=summary_json.get("statistics", {}),
            raw_output_dir=str(out_dir),
        )

    # ------------------------------------------------------------------
    # EVENT LOGS (.evtx)
    # ------------------------------------------------------------------
    def _extract_eventlog(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        in_dir = output_root / "eventlog_input"
        out_dir = output_root / "eventlog_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)

        EventLogsAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_eventlog_dir(
            evidence_id=evidence_id,
            source_filename=source_filename,
            source_hash=source_hash,
            analyzed_dir=out_dir,
        )

    def _normalize_eventlog_dir(
        self,
        *,
        evidence_id: str,
        source_filename: str,
        source_hash: str,
        analyzed_dir: Path,
    ) -> ExtractionReport:
        summary = _load_json_if_exists(analyzed_dir / "eventlogs_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "eventlogs_errors.json") or []
        limitations = [
            "EventLogsAnalyzer targets security logons (4624/4625/4672/4634), process creations (4688/Sysmon 1), service installs (7045), PowerShell (4104), and RDP (21/22/25); other Event IDs are counted in statistics only."
        ]

        mapping = [
            ("security_logons.json", "evtx_logon", lambda r: f"Logon Event {r.get('event_id')} user={r.get('target_username')} src={r.get('source_ip', '')}"),
            ("process_creations.json", "evtx_process_creation", lambda r: f"Process Create Event {r.get('event_id')} proc={r.get('process_name', r.get('new_process_name', ''))} cmd={r.get('command_line', '')}"),
            ("services_installed.json", "evtx_service_installed", lambda r: f"Service Installed: {r.get('service_name', '')} image={r.get('image_path', '')}"),
            ("powershell_activity.json", "evtx_powershell", lambda r: f"PowerShell ScriptBlock Event 4104 ({r.get('file', '')})"),
            ("rdp_sessions.json", "evtx_rdp_session", lambda r: f"RDP Event {r.get('event_id')} user={r.get('user', '')}"),
        ]
        artifacts: list[NormalizedArtifact] = []
        for fname, art_type, summarizer in mapping:
            rows = _load_json_if_exists(analyzed_dir / fname) or []
            for idx, row in enumerate(rows):
                artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="logs",
                        artifact_type=art_type,
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator=f"evtx:{row.get('file', source_filename)}:{art_type}[{idx}]",
                        tool="prot1_core.EventLogsAnalyzer",
                        status="COMPLETED_WITH_LIMITATIONS",
                        limitations=limitations,
                        event_timestamp=_parse_iso_dt(row.get("timestamp")),
                        summary=summarizer(row),
                        payload=row,
                    )
                )

        if not artifacts and summary.get("statistics", {}).get("total_records", 0) > 0:
            artifacts.append(
                self._make_artifact(
                    evidence_id=evidence_id,
                    domain="logs",
                    artifact_type="evtx_summary_only",
                    source_filename=source_filename,
                    source_hash=source_hash,
                    locator=f"evtx:{source_filename}:summary",
                    tool="prot1_core.EventLogsAnalyzer",
                    status="COMPLETED_WITH_LIMITATIONS",
                    limitations=limitations,
                    summary=f"Parsed {summary['statistics']['total_records']} EVTX records; 0 matched high-value security/process/service/PowerShell/RDP IDs.",
                    payload=summary,
                )
            )

        status: ExtractionStatus = (
            "COMPLETED_WITH_LIMITATIONS"
            if artifacts
            else ("FAILED" if errors_raw else "INSUFFICIENT_EVIDENCE")
        )
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="eventlog",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=limitations,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    # ------------------------------------------------------------------
    # REGISTRY HIVES
    # ------------------------------------------------------------------
    def _extract_registry(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        in_dir = output_root / "registry_input"
        out_dir = output_root / "registry_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        target_name = working_copy.name
        # Fix prot1-main limitation: standalone NTUSER.DAT needs *_NTUSER.DAT suffix for RegistryAnalyzer
        if target_name.upper() == "NTUSER.DAT":
            target_name = "user_NTUSER.DAT"
        shutil.copy2(working_copy, in_dir / target_name)

        RegistryAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_registry_dir(
            evidence_id=evidence_id,
            source_filename=source_filename,
            source_hash=source_hash,
            analyzed_dir=out_dir,
        )

    def _normalize_registry_dir(
        self,
        *,
        evidence_id: str,
        source_filename: str,
        source_hash: str,
        analyzed_dir: Path,
    ) -> ExtractionReport:
        summary = _load_json_if_exists(analyzed_dir / "registry_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "registry_errors.json") or []
        limitations = [
            "RegistryAnalyzer parses SOFTWARE (installed software, Run keys), SYSTEM (USBSTOR devices), and NTUSER.DAT (Run keys, RecentDocs); SAM, SECURITY, and Amcache.hve parsing is not currently implemented."
        ]

        mapping = [
            ("installed_software.json", "registry_installed_software", lambda r: f"Installed software: {r.get('name', '')} {r.get('version', '')}"),
            ("usb_devices.json", "registry_usb_device", lambda r: f"USB device: {r.get('friendly_name', r.get('device_id', ''))}"),
            ("run_keys.json", "registry_run_key", lambda r: f"Persistence Run key [{r.get('hive', '')}] {r.get('name', '')} -> {r.get('command', r.get('value', ''))}"),
            ("recent_files.json", "registry_recent_file", lambda r: f"Recent document: {r.get('filename', r.get('value', ''))}"),
        ]
        artifacts: list[NormalizedArtifact] = []
        for fname, art_type, summarizer in mapping:
            rows = _load_json_if_exists(analyzed_dir / fname) or []
            for idx, row in enumerate(rows):
                artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="registry",
                        artifact_type=art_type,
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator=f"registry:{row.get('hive', source_filename)}:{row.get('key_path', art_type)}[{idx}]",
                        tool="prot1_core.RegistryAnalyzer",
                        status="COMPLETED_WITH_LIMITATIONS",
                        limitations=limitations,
                        event_timestamp=_parse_iso_dt(row.get("last_modified") or row.get("timestamp")),
                        summary=summarizer(row),
                        payload=row,
                    )
                )

        if not artifacts and summary.get("statistics", {}).get("hives_processed", 0) > 0:
            artifacts.append(
                self._make_artifact(
                    evidence_id=evidence_id,
                    domain="registry",
                    artifact_type="registry_hive_summary",
                    source_filename=source_filename,
                    source_hash=source_hash,
                    locator=f"registry:{source_filename}:summary",
                    tool="prot1_core.RegistryAnalyzer",
                    status="COMPLETED_WITH_LIMITATIONS",
                    limitations=limitations,
                    summary=f"Processed registry hive(s) ({summary.get('status')}); 0 entries in targeted software/USB/Run/RecentDocs keys.",
                    payload=summary,
                )
            )

        reg_status = summary.get("status", "")
        if reg_status in {"FAILED", "PARSER_UNAVAILABLE"} and not artifacts:
            status: ExtractionStatus = "FAILED"
        elif artifacts:
            status = "COMPLETED_WITH_LIMITATIONS"
        else:
            status = "INSUFFICIENT_EVIDENCE"

        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="registry",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=limitations,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    # ------------------------------------------------------------------
    # BROWSER
    # ------------------------------------------------------------------
    def _extract_browser(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        in_dir = output_root / "browser_input"
        out_dir = output_root / "browser_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)
        BrowserAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_browser_dir(
            evidence_id=evidence_id,
            source_filename=source_filename,
            source_hash=source_hash,
            analyzed_dir=out_dir,
        )

    def _normalize_browser_dir(
        self,
        *,
        evidence_id: str,
        source_filename: str,
        source_hash: str,
        analyzed_dir: Path,
    ) -> ExtractionReport:
        summary = _load_json_if_exists(analyzed_dir / "browser_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "browser_errors.json") or []
        artifacts: list[NormalizedArtifact] = []
        mapping = [
            ("browser_history.json", "browser_history", lambda r: f"[{r.get('browser')}] Visited {r.get('url')} ({r.get('title', '')})", "last_visit_time"),
            ("browser_downloads.json", "browser_download", lambda r: f"[{r.get('browser')}] Download {r.get('target_path', '')} from {r.get('url', '')}", "start_time"),
            ("browser_cookies.json", "browser_cookie", lambda r: f"[{r.get('browser')}] Cookie {r.get('host')}:{r.get('name')}", "creation_time"),
            ("browser_autofill.json", "browser_autofill", lambda r: f"[{r.get('browser')}] Autofill {r.get('name')}={r.get('value')}", None),
        ]
        for fname, art_type, summarizer, ts_key in mapping:
            rows = _load_json_if_exists(analyzed_dir / fname) or []
            for idx, row in enumerate(rows):
                artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="disk",
                        artifact_type=art_type,
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator=f"browser:{art_type}[{idx}]",
                        tool="prot1_core.BrowserAnalyzer",
                        status="COMPLETED",
                        event_timestamp=_parse_iso_dt(row.get(ts_key)) if ts_key else None,
                        summary=summarizer(row),
                        payload=row,
                    )
                )
        status: ExtractionStatus = "COMPLETED" if artifacts else ("FAILED" if errors_raw else "INSUFFICIENT_EVIDENCE")
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="browser",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    # ------------------------------------------------------------------
    # LNK / PREFETCH / MFT / JUMPLIST / RECYCLE BIN
    # ------------------------------------------------------------------
    def _extract_lnk(self, *, evidence_id: str, working_copy: Path, source_filename: str, source_hash: str, output_root: Path) -> ExtractionReport:
        in_dir = output_root / "lnk_input"
        out_dir = output_root / "lnk_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)
        LNKAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_lnk_dir(evidence_id=evidence_id, source_filename=source_filename, source_hash=source_hash, analyzed_dir=out_dir)

    def _normalize_lnk_dir(self, *, evidence_id: str, source_filename: str, source_hash: str, analyzed_dir: Path) -> ExtractionReport:
        rows = _load_json_if_exists(analyzed_dir / "lnk_analysis.json") or []
        summary = _load_json_if_exists(analyzed_dir / "lnk_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "lnk_errors.json") or []
        artifacts = [
            self._make_artifact(
                evidence_id=evidence_id,
                domain="disk",
                artifact_type="lnk_shortcut",
                source_filename=source_filename,
                source_hash=source_hash,
                locator=f"lnk:{r.get('source_file', source_filename)}",
                tool="prot1_core.LNKAnalyzer",
                status="COMPLETED",
                event_timestamp=_parse_iso_dt((r.get("timestamps") or {}).get("target_accessed") or (r.get("timestamps") or {}).get("target_created")),
                summary=f"LNK {r.get('source_file')} -> target={r.get('target_path', r.get('relative_path', 'unknown'))}",
                payload=r,
            )
            for r in rows
        ]
        status: ExtractionStatus = "COMPLETED" if artifacts else ("FAILED" if errors_raw else "INSUFFICIENT_EVIDENCE")
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="lnk",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    def _extract_prefetch(self, *, evidence_id: str, working_copy: Path, source_filename: str, source_hash: str, output_root: Path) -> ExtractionReport:
        in_dir = output_root / "prefetch_input"
        out_dir = output_root / "prefetch_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)
        PrefetchAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_prefetch_dir(evidence_id=evidence_id, source_filename=source_filename, source_hash=source_hash, analyzed_dir=out_dir)

    def _normalize_prefetch_dir(self, *, evidence_id: str, source_filename: str, source_hash: str, analyzed_dir: Path) -> ExtractionReport:
        rows = _load_json_if_exists(analyzed_dir / "prefetch_analysis.json") or []
        summary = _load_json_if_exists(analyzed_dir / "prefetch_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "prefetch_errors.json") or []
        artifacts: list[NormalizedArtifact] = []
        all_lims: list[str] = []
        for r in rows:
            lims = []
            if r.get("compressed"):
                msg = f"Compressed Windows Prefetch ({r.get('compression_signature', 'MAM')}) detected for {r.get('source_file')}; decompression not supported by prot1_core.PrefetchAnalyzer."
                lims.append(msg)
                all_lims.append(msg)
            last_run = None
            runs = r.get("last_run_times") or []
            if runs:
                last_run = _parse_iso_dt(runs[0])
            artifacts.append(
                self._make_artifact(
                    evidence_id=evidence_id,
                    domain="disk",
                    artifact_type="prefetch_execution",
                    source_filename=source_filename,
                    source_hash=source_hash,
                    locator=f"prefetch:{r.get('source_file', source_filename)}",
                    tool="prot1_core.PrefetchAnalyzer",
                    status="COMPLETED_WITH_LIMITATIONS" if lims else "COMPLETED",
                    limitations=lims,
                    event_timestamp=last_run,
                    summary=f"Prefetch {r.get('executable_name') or r.get('source_file')} runs={r.get('run_count')} compressed={r.get('compressed')}",
                    payload=r,
                )
            )
        status: ExtractionStatus = "COMPLETED_WITH_LIMITATIONS" if all_lims else ("COMPLETED" if artifacts else "INSUFFICIENT_EVIDENCE")
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="prefetch",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=all_lims,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    def _extract_mft(self, *, evidence_id: str, working_copy: Path, source_filename: str, source_hash: str, output_root: Path) -> ExtractionReport:
        in_dir = output_root / "mft_input"
        out_dir = output_root / "mft_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / "$MFT")
        MFTAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_mft_dir(evidence_id=evidence_id, source_filename=source_filename, source_hash=source_hash, analyzed_dir=out_dir)

    def _normalize_mft_dir(self, *, evidence_id: str, source_filename: str, source_hash: str, analyzed_dir: Path) -> ExtractionReport:
        summary = _load_json_if_exists(analyzed_dir / "mft_summary.json") or {}
        records = _load_json_if_exists(analyzed_dir / "mft_analysis.json") or []
        errors_raw = _load_json_if_exists(analyzed_dir / "mft_errors.json") or []
        lims = ["MFTAnalyzer performs lightweight 1024-byte FILE record signature and active/inactive counts; full NTFS filename/SI attribute parsing is not implemented."]
        artifacts = [
            self._make_artifact(
                evidence_id=evidence_id,
                domain="disk",
                artifact_type="mft_record_metadata",
                source_filename=source_filename,
                source_hash=source_hash,
                locator=f"mft:record[{r.get('record_number', idx)}]",
                tool="prot1_core.MFTAnalyzer",
                status="COMPLETED_WITH_LIMITATIONS",
                limitations=lims,
                summary=f"MFT record #{r.get('record_number', idx)} active={r.get('in_use')}",
                payload=r,
            )
            for idx, r in enumerate(records[:500])
        ]
        if not artifacts and summary:
            artifacts.append(
                self._make_artifact(
                    evidence_id=evidence_id,
                    domain="disk",
                    artifact_type="mft_structure_summary",
                    source_filename=source_filename,
                    source_hash=source_hash,
                    locator="mft:summary",
                    tool="prot1_core.MFTAnalyzer",
                    status="COMPLETED_WITH_LIMITATIONS",
                    limitations=lims,
                    summary=f"MFT structural summary: {summary.get('statistics', {})}",
                    payload=summary,
                )
            )
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="mft",
            source_filename=source_filename,
            source_hash=source_hash,
            status="COMPLETED_WITH_LIMITATIONS" if artifacts else "INSUFFICIENT_EVIDENCE",
            artifacts=artifacts,
            limitations=lims,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    def _extract_jumplist(self, *, evidence_id: str, working_copy: Path, source_filename: str, source_hash: str, output_root: Path) -> ExtractionReport:
        in_dir = output_root / "jumplist_input"
        out_dir = output_root / "jumplist_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)
        JumpListAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_jumplist_dir(evidence_id=evidence_id, source_filename=source_filename, source_hash=source_hash, analyzed_dir=out_dir)

    def _normalize_jumplist_dir(self, *, evidence_id: str, source_filename: str, source_hash: str, analyzed_dir: Path) -> ExtractionReport:
        auto = _load_json_if_exists(analyzed_dir / "jumplist_automatic.json") or []
        cust = _load_json_if_exists(analyzed_dir / "jumplist_custom.json") or []
        summary = _load_json_if_exists(analyzed_dir / "jumplist_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "jumplist_errors.json") or []
        lims = ["JumpListAnalyzer inspects OLE streams and DestList presence; full binary DestList row decoding is not implemented."]
        artifacts = [
            self._make_artifact(
                evidence_id=evidence_id,
                domain="disk",
                artifact_type="jumplist_container",
                source_filename=source_filename,
                source_hash=source_hash,
                locator=f"jumplist:{r.get('source_file', source_filename)}",
                tool="prot1_core.JumpListAnalyzer",
                status="COMPLETED_WITH_LIMITATIONS",
                limitations=lims,
                summary=f"JumpList {r.get('source_file')} app_id={r.get('app_id', '')}",
                payload=r,
            )
            for r in (auto + cust)
        ]
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="jumplist",
            source_filename=source_filename,
            source_hash=source_hash,
            status="COMPLETED_WITH_LIMITATIONS" if artifacts else "INSUFFICIENT_EVIDENCE",
            artifacts=artifacts,
            limitations=lims,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    def _extract_recyclebin(self, *, evidence_id: str, working_copy: Path, source_filename: str, source_hash: str, output_root: Path) -> ExtractionReport:
        in_dir = output_root / "recyclebin_input"
        out_dir = output_root / "recyclebin_analysis"
        in_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(working_copy, in_dir / working_copy.name)
        RecycleBinAnalyzer(in_dir, out_dir).analyze()
        return self._normalize_recyclebin_dir(evidence_id=evidence_id, source_filename=source_filename, source_hash=source_hash, analyzed_dir=out_dir)

    def _normalize_recyclebin_dir(self, *, evidence_id: str, source_filename: str, source_hash: str, analyzed_dir: Path) -> ExtractionReport:
        rows = _load_json_if_exists(analyzed_dir / "recyclebin_analysis.json") or []
        summary = _load_json_if_exists(analyzed_dir / "recyclebin_summary.json") or {}
        errors_raw = _load_json_if_exists(analyzed_dir / "recyclebin_errors.json") or []
        artifacts = [
            self._make_artifact(
                evidence_id=evidence_id,
                domain="disk",
                artifact_type="recyclebin_deletion",
                source_filename=source_filename,
                source_hash=source_hash,
                locator=f"recyclebin:{r.get('i_file', source_filename)}",
                tool="prot1_core.RecycleBinAnalyzer",
                status="COMPLETED",
                event_timestamp=_parse_iso_dt(r.get("deleted_timestamp")),
                summary=f"Deleted file {r.get('original_path', '')} ({r.get('original_size_bytes', 0)} bytes)",
                payload=r,
            )
            for r in rows
        ]
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="recyclebin",
            source_filename=source_filename,
            source_hash=source_hash,
            status="COMPLETED" if artifacts else ("FAILED" if errors_raw else "INSUFFICIENT_EVIDENCE"),
            artifacts=artifacts,
            errors=[e.get("error", str(e)) for e in errors_raw],
            statistics=summary.get("statistics", {}),
            raw_output_dir=str(analyzed_dir),
        )

    # ------------------------------------------------------------------
    # DISK IMAGE (.E01 / .raw / .img / .dd)
    # ------------------------------------------------------------------
    def _extract_disk_image(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        disk_out = output_root / "disk"
        disk_out.mkdir(parents=True, exist_ok=True)
        analyzed_dir = disk_out / "analyzed"
        analyzed_dir.mkdir(parents=True, exist_ok=True)

        try:
            reader = ImageFactory.create(str(working_copy))
        except (ValueError, FileNotFoundError) as exc:
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type="disk",
                source_filename=source_filename,
                source_hash=source_hash,
                status="FAILED",
                artifacts=[],
                limitations=[f"Unsupported or missing disk image format: {exc}"],
                errors=[str(exc)],
                statistics={"mountable_partitions": 0, "windows_partitions": 0, "extractor_runs": []},
                raw_output_dir=str(disk_out),
            )

        try:
            reader.open()
        except (ValueError, RuntimeError, Exception) as exc:
            return ExtractionReport(
                evidence_id=evidence_id,
                evidence_type="disk",
                source_filename=source_filename,
                source_hash=source_hash,
                status="FAILED",
                artifacts=[],
                limitations=[f"Disk image open failed: {exc}"],
                errors=[str(exc)],
                statistics={"mountable_partitions": 0, "windows_partitions": 0, "extractor_runs": []},
                raw_output_dir=str(disk_out),
            )

        mountable_partitions = 0
        windows_partitions = 0
        raw_results: list[dict[str, Any]] = []
        errors: list[str] = []
        non_win_artifacts: list[NormalizedArtifact] = []
        non_win_limitations: list[str] = []

        try:
            try:
                partitions = PartitionExtractor(reader).get_partitions()
            except RuntimeError as exc:
                errors.append(f"Partition enumeration failed: {exc}")
                partitions = []
            except Exception as exc:
                errors.append(f"Unexpected partition error: {exc}")
                partitions = []

            for partition in partitions:
                try:
                    fs = FileSystem(reader, partition)
                except Exception as exc:
                    errors.append(f"Partition {partition.start} mount skipped: {exc}")
                    continue
                mountable_partitions += 1
                if not fs.exists("/Windows"):
                    lim = (
                        f"Partition offset={partition.start} has no /Windows directory; "
                        "Windows OS extractors skipped and data directory listing recorded."
                    )
                    non_win_limitations.append(lim)
                    queue = ["/"]
                    seen_dirs: set[str] = set()
                    recorded_entries = 0
                    while queue and recorded_entries < 200:
                        cur_dir = queue.pop(0)
                        if cur_dir in seen_dirs:
                            continue
                        seen_dirs.add(cur_dir)
                        try:
                            entries = fs.list_directory(cur_dir)
                        except Exception:
                            continue
                        for entry in entries:
                            name = entry.get("name", "")
                            etype = entry.get("type", "Unknown")
                            full_p = f"/{name}" if cur_dir == "/" else f"{cur_dir}/{name}"
                            non_win_artifacts.append(
                                self._make_artifact(
                                    evidence_id=evidence_id,
                                    domain="disk",
                                    artifact_type="disk_filesystem_entry",
                                    source_filename=source_filename,
                                    source_hash=source_hash,
                                    locator=f"disk:part_{partition.start}:{full_p}",
                                    tool="prot1_core.FileSystem",
                                    status="COMPLETED_WITH_LIMITATIONS",
                                    limitations=[lim],
                                    summary=f"{etype} entry '{full_p}' on non-Windows partition offset={partition.start}",
                                    payload={"partition_start": partition.start, "path": full_p, "type": etype},
                                )
                            )
                            recorded_entries += 1
                            if etype == "Directory" and full_p.count("/") <= 3 and recorded_entries < 200:
                                queue.append(full_p)
                            if recorded_entries >= 200:
                                break
                    continue
                windows_partitions += 1
                users = UserDiscovery(fs).get_users()
                ctx = ExtractionContext(
                    filesystem=fs,
                    partition=partition,
                    partition_id=partition.start,
                    users=users,
                    output_dir=str(disk_out),
                    image_name=working_copy.name,
                )
                for extractor in PluginLoader().load(ctx):
                    try:
                        raw_results.append(extractor.extract())
                    except Exception as exc:
                        errors.append(f"{extractor.__class__.__name__}: {exc}")
        finally:
            try:
                reader.close()
            except Exception:
                pass

        # Run prot1-main analyzers on extracted directories
        analyzer_specs = [
            (disk_out / "registry", RegistryAnalyzer, self._normalize_registry_dir),
            (disk_out / "browser", BrowserAnalyzer, self._normalize_browser_dir),
            (disk_out / "event_logs", EventLogsAnalyzer, self._normalize_eventlog_dir),
            (disk_out / "jump_lists", JumpListAnalyzer, self._normalize_jumplist_dir),
            (disk_out / "lnk", LNKAnalyzer, self._normalize_lnk_dir),
            (disk_out / "mft", MFTAnalyzer, self._normalize_mft_dir),
            (disk_out / "prefetch", PrefetchAnalyzer, self._normalize_prefetch_dir),
            (disk_out / "recycle_bin", RecycleBinAnalyzer, self._normalize_recyclebin_dir),
        ]
        all_artifacts: list[NormalizedArtifact] = list(non_win_artifacts)
        all_limitations: list[str] = list(non_win_limitations)
        for raw_sub, analyzer_cls, normalizer in analyzer_specs:
            if raw_sub.exists():
                try:
                    analyzer_cls(raw_sub, analyzed_dir).analyze()
                    sub_report = normalizer(
                        evidence_id=evidence_id,
                        source_filename=source_filename,
                        source_hash=source_hash,
                        analyzed_dir=analyzed_dir,
                    )
                    all_artifacts.extend(sub_report.artifacts)
                    all_limitations.extend(sub_report.limitations)
                except Exception as exc:
                    errors.append(f"{analyzer_cls.__name__}: {exc}")

        if (disk_out / "email").exists():
            EmailAnalyzer(disk_out / "email", analyzed_dir).analyze()
            for item in enrich_email_directory(disk_out / "email"):
                all_artifacts.append(
                    self._make_artifact(
                        evidence_id=evidence_id,
                        domain="email",
                        artifact_type="email_message",
                        source_filename=source_filename,
                        source_hash=source_hash,
                        locator=f"disk_email:{item['locator']}",
                        tool="prot1_core.EmailAnalyzer+email_enrichment",
                        status="COMPLETED",
                        event_timestamp=_parse_iso_dt(item.get("date")),
                        summary=f"Email '{item.get('subject')}' From={item.get('from')}",
                        payload=item,
                    )
                )

        if windows_partitions == 0 and not non_win_artifacts:
            all_limitations.append("No Windows partition (/Windows) or mountable directory entries found in disk image.")

        if not all_artifacts:
            status: ExtractionStatus = "FAILED" if (errors or mountable_partitions == 0) else "INSUFFICIENT_EVIDENCE"
        elif all_limitations or errors:
            status: ExtractionStatus = "COMPLETED_WITH_LIMITATIONS"
        else:
            status: ExtractionStatus = "COMPLETED"
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="disk",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=all_artifacts,
            limitations=list(dict.fromkeys(all_limitations)),
            errors=errors,
            statistics={
                "mountable_partitions": mountable_partitions,
                "windows_partitions": windows_partitions,
                "extractor_runs": raw_results,
            },
            raw_output_dir=str(disk_out),
        )

    # ------------------------------------------------------------------
    # MEMORY IMAGE (.mem / .dmp / .vmem / mem .raw)
    # ------------------------------------------------------------------
    def _extract_memory_image(
        self,
        *,
        evidence_id: str,
        working_copy: Path,
        source_filename: str,
        source_hash: str,
        output_root: Path,
    ) -> ExtractionReport:
        from sherlock_forensic.prot1_core.memory.collector import ArtifactCollector
        from sherlock_forensic.prot1_core.memory.merger import ArtifactMerger
        from sherlock_forensic.prot1_core.memory.plugin_orchestrator import PluginOrchestrator

        mem_out = output_root / "memory"
        mem_out.mkdir(parents=True, exist_ok=True)
        orchestrator = PluginOrchestrator(working_copy, output_dir=mem_out)
        if "windows.netscan" not in orchestrator.plugins:
            orchestrator.plugins.append("windows.netscan")

        exec_results = orchestrator.run_all()
        collector = ArtifactCollector(output_dir=mem_out)
        if "windows.netscan" not in collector.PLUGIN_MAP.get("network", []):
            collector.PLUGIN_MAP["network"] = ["windows.netscan"]
        collected = collector.collect()
        ArtifactMerger(collected, exec_results, output_dir=mem_out).save()

        artifacts: list[NormalizedArtifact] = []
        failed_plugins = exec_results.get("failed", {})
        limitations = [f"Volatility plugin failed: {p}: {d.get('error', 'unknown')}" for p, d in failed_plugins.items()]

        for category, plugins_dict in collected.items():
            for plugin_name, rows in plugins_dict.items():
                if not isinstance(rows, list):
                    continue
                for idx, row in enumerate(rows):
                    if not isinstance(row, dict):
                        continue
                    artifacts.append(
                        self._make_artifact(
                            evidence_id=evidence_id,
                            domain="memory",
                            artifact_type=f"memory_{plugin_name.replace('.', '_')}",
                            source_filename=source_filename,
                            source_hash=source_hash,
                            locator=f"volatility3:{plugin_name}[{idx}]",
                            tool="forensic.vendor.volatility3",
                            status="COMPLETED_WITH_LIMITATIONS" if limitations else "COMPLETED",
                            limitations=limitations,
                            summary=f"[{plugin_name}] {row.get('ImageFileName') or row.get('Name') or row.get('CommandLine') or str(row)[:140]}",
                            payload=row,
                        )
                    )

        status: ExtractionStatus = (
            "COMPLETED_WITH_LIMITATIONS"
            if artifacts and limitations
            else ("COMPLETED" if artifacts else ("FAILED" if failed_plugins else "INSUFFICIENT_EVIDENCE"))
        )
        return ExtractionReport(
            evidence_id=evidence_id,
            evidence_type="memory",
            source_filename=source_filename,
            source_hash=source_hash,
            status=status,
            artifacts=artifacts,
            limitations=limitations,
            errors=[f"{k}: {v.get('error')}" for k, v in failed_plugins.items()],
            statistics={
                "successful_plugins": len(exec_results.get("successful", {})),
                "failed_plugins": len(failed_plugins),
            },
            raw_output_dir=str(mem_out),
        )
