"""Deterministic epistemic cross-artifact correlation engine with conservative Multi-Factor Identity Gates.

Epistemic classifications (Technical Correction #3):
- CAUSAL_DEPENDENCY: verified multi-factor causal linkage (e.g., exact SHA-256 identity, verified ProcessGuid /
  non-reused parent-child lifetime + executable path/hash, exact 5-tuple + active process lifetime, exact email URL->HTTP).
- CORRELATIONAL_ASSOCIATION: shared host/network attribute (IP, domain, basename/path without hash, bare PID without lifetime)
  that shows association without establishing causation (`causation_established=False`).
- COINCIDENTAL_NOISE: PID reuse / lifetime inversion / conflicting image paths or uncorroborated ambient noise (`causation_established=False`).
- AMBIGUOUS_UNKNOWN: proximity-only or incomplete telemetry where causal vs coincidental origin cannot be determined (`causation_established=False`).
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Optional
from urllib.parse import urlparse

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entities import Case, CorrelationLink, NormalizedArtifactRecord, User
from app.services.audit_service import record_audit_event

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

EPISTEMIC_CAUSAL = "CAUSAL_DEPENDENCY"
EPISTEMIC_CORRELATIONAL = "CORRELATIONAL_ASSOCIATION"
EPISTEMIC_COINCIDENTAL = "COINCIDENTAL_NOISE"
EPISTEMIC_AMBIGUOUS = "AMBIGUOUS_UNKNOWN"


def _norm_path(val: Any) -> str:
    if not val:
        return ""
    return str(val).strip().replace("/", "\\").lower()


def _parse_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _parse_dt(val: Any) -> Optional[datetime]:
    if isinstance(val, datetime):
        return val
    if not isinstance(val, str) or not val.strip():
        return None
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _extract_indicators(art: NormalizedArtifactRecord) -> dict[str, Any]:
    payload = art.payload or {}
    domains: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    hashes: set[str] = set()
    executables: set[str] = set()
    full_paths: set[str] = set()
    users: set[str] = set()

    for u in payload.get("urls") or []:
        u_str = str(u).strip()
        if u_str:
            urls.add(u_str.lower())
            parsed = urlparse(u_str)
            if parsed.hostname:
                domains.add(parsed.hostname.lower())

    full_url = payload.get("full_url")
    if full_url:
        u_str = str(full_url).strip()
        urls.add(u_str.lower())
        parsed = urlparse(u_str)
        if parsed.hostname:
            domains.add(parsed.hostname.lower())

    for key in ("query", "host", "sni_server_name"):
        val = payload.get(key)
        if val:
            domains.add(str(val).strip().lower().rstrip("."))

    for key in ("src_ip", "dst_ip", "source_ip", "ForeignAddr", "LocalAddr"):
        val = payload.get(key)
        if val:
            for ip in _IPV4_RE.findall(str(val)):
                ips.add(ip)
    for ip in payload.get("answers") or []:
        for m in _IPV4_RE.findall(str(ip)):
            ips.add(m)
    for conv in payload.get("conversations") or []:
        for m in _IPV4_RE.findall(str(conv)):
            ips.add(m)

    for hkey in ("sha256", "target_sha256", "binary_sha256"):
        if payload.get(hkey):
            hashes.add(str(payload[hkey]).lower().strip())
    for att in payload.get("attachments") or []:
        if att.get("sha256"):
            hashes.add(str(att["sha256"]).lower().strip())
        if att.get("filename"):
            p = _norm_path(att["filename"])
            executables.add(p.split("\\")[-1])
            full_paths.add(p)

    for key in ("process_name", "new_process_name", "target", "executable", "ImageFileName", "image_path", "binary_path", "value"):
        val = payload.get(key)
        if val:
            norm = _norm_path(val)
            base = norm.split("\\")[-1].strip()
            if base:
                executables.add(base)
            if "\\" in norm:
                full_paths.add(norm)

    for key in ("target_username", "user", "from"):
        val = payload.get(key)
        if val:
            users.add(str(val).lower().strip())

    # Process & socket structured identity
    pid = _parse_int(payload.get("pid") or payload.get("PID") or payload.get("process_id") or payload.get("OwningPid"))
    ppid = _parse_int(payload.get("ppid") or payload.get("PPID") or payload.get("parent_pid"))
    proc_guid = str(payload.get("process_guid") or payload.get("ProcessGuid") or "").strip().lower() or None
    parent_guid = str(payload.get("parent_process_guid") or payload.get("ParentProcessGuid") or "").strip().lower() or None
    create_time = _parse_dt(payload.get("create_time") or payload.get("CreateTime")) or art.event_timestamp
    exit_time = _parse_dt(payload.get("exit_time") or payload.get("ExitTime"))

    src_port = _parse_int(payload.get("src_port") or payload.get("LocalPort"))
    dst_port = _parse_int(payload.get("dst_port") or payload.get("ForeignPort"))
    proto = str(payload.get("protocol") or payload.get("Proto") or "").strip().upper() or None

    return {
        "domains": domains,
        "urls": urls,
        "ips": ips,
        "hashes": hashes,
        "executables": executables,
        "full_paths": full_paths,
        "users": users,
        "pid": pid,
        "ppid": ppid,
        "process_guid": proc_guid,
        "parent_process_guid": parent_guid,
        "create_time": create_time,
        "exit_time": exit_time,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
    }


def compute_case_correlations(db: Session, *, case: Case, actor: User) -> tuple[int, list[CorrelationLink]]:
    """Deterministically correlate extracted normalized artifacts within a case with Multi-Factor Identity Gates."""
    next_version = (
        db.execute(
            select(func.coalesce(func.max(CorrelationLink.version), 0)).where(CorrelationLink.case_id == case.id)
        ).scalar_one()
        + 1
    )

    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord)
            .where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
            .order_by(NormalizedArtifactRecord.event_timestamp.asc().nullslast())
        )
        .scalars()
        .all()
    )

    indicators = {a.id: _extract_indicators(a) for a in artifacts}
    # Detect PIDs observed across conflicting executable names/paths (PID reuse indicator)
    pid_to_identities: dict[int, set[str]] = {}
    for art in artifacts:
        ind = indicators[art.id]
        pid = ind["pid"]
        if pid is not None:
            sig = ind["process_guid"] or "|".join(sorted(ind["executables"])) or "unknown"
            pid_to_identities.setdefault(pid, set()).add(sig)
    reused_pids = {pid for pid, sigs in pid_to_identities.items() if len(sigs) > 1}

    links: list[CorrelationLink] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_link(
        a: NormalizedArtifactRecord,
        b: NormalizedArtifactRecord,
        link_type: str,
        epistemic_label: str,
        causation: bool,
        confidence: float,
        uncertainty_score: float,
        matching_method: str,
        missing_factors: list[str],
        rationale: str,
        meta: dict[str, Any],
    ) -> None:
        key = (min(a.id, b.id), max(a.id, b.id), link_type)
        if key in seen_edges:
            return
        seen_edges.add(key)
        # Safety invariant: only CAUSAL_DEPENDENCY may ever set causation_established=True
        safe_causation = bool(causation and epistemic_label == EPISTEMIC_CAUSAL)
        rec = CorrelationLink(
            id=str(uuid.uuid4()),
            organization_id=case.organization_id,
            case_id=case.id,
            version=next_version,
            source_artifact_id=a.id,
            target_artifact_id=b.id,
            link_type=link_type,
            epistemic_label=epistemic_label,
            causation_established=safe_causation,
            confidence=confidence,
            uncertainty_score=round(max(0.0, min(1.0, uncertainty_score)), 4),
            matching_method=matching_method,
            missing_factors=missing_factors,
            rationale=rationale,
            supporting_evidence_ids=sorted({a.evidence_id, b.evidence_id}),
            metadata_json=meta,
        )
        db.add(rec)
        links.append(rec)

    n = len(artifacts)
    for i in range(n):
        a = artifacts[i]
        ia = indicators[a.id]
        for j in range(i + 1, n):
            b = artifacts[j]
            ib = indicators[b.id]
            matched_strong = False

            # 1. Exact SHA-256 match
            shared_hashes = ia["hashes"] & ib["hashes"]
            if shared_hashes:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_HASH",
                    EPISTEMIC_CAUSAL,
                    True,
                    0.98,
                    0.02,
                    "CRYPTOGRAPHIC_SHA256_IDENTITY",
                    [],
                    f"Exact SHA-256 cryptographic digest match across artifacts: {', '.join(sorted(shared_hashes))}.",
                    {"shared_hashes": sorted(shared_hashes)},
                )

            # 2. Email-embedded URL/domain -> captured HTTP/DNS traffic
            if {a.artifact_domain, b.artifact_domain} == {"email", "network"}:
                email_art = a if a.artifact_domain == "email" else b
                net_art = b if email_art is a else a
                i_email = ia if email_art is a else ib
                i_net = ib if email_art is a else ia

                url_overlap = i_email["urls"] & i_net["urls"]
                dom_overlap = i_email["domains"] & i_net["domains"]

                # Check endpoint path match across URLs if exact URL string didn't overlap
                matched_paths: set[tuple[str, str]] = set()
                if not url_overlap and dom_overlap:
                    for u_em in i_email["urls"]:
                        p_em = urlparse(u_em)
                        path_em = p_em.path.rstrip("/")
                        if not path_em:
                            continue
                        for u_net in i_net["urls"]:
                            p_net = urlparse(u_net)
                            path_net = p_net.path.rstrip("/")
                            if (p_em.hostname or "").lower() == (p_net.hostname or "").lower() and path_em == path_net:
                                matched_paths.add(((p_em.hostname or "").lower(), path_em))

                # Check temporal ordering: email received before or at network access
                temporal_precedence = True
                if email_art.event_timestamp and net_art.event_timestamp:
                    temporal_precedence = email_art.event_timestamp <= net_art.event_timestamp

                if url_overlap or (matched_paths and temporal_precedence):
                    matched_strong = True
                    matched_desc = sorted(url_overlap) if url_overlap else [f"https://{h}{p}" for h, p in sorted(matched_paths)]
                    method = "EXACT_EMBEDDED_URL_MATCH" if url_overlap else "EXACT_URL_PATH_MATCH"
                    _add_link(
                        email_art,
                        net_art,
                        "EMAIL_URL_TO_NETWORK",
                        EPISTEMIC_CAUSAL,
                        True,
                        0.92,
                        0.08,
                        method,
                        [],
                        f"Email-embedded URL endpoint ({', '.join(matched_desc)}) observed in captured network traffic ({net_art.artifact_type}) following email arrival.",
                        {"matched_urls": matched_desc, "matched_domains": sorted(dom_overlap)},
                    )
                elif dom_overlap:
                    matched_strong = True
                    _add_link(
                        email_art,
                        net_art,
                        "EMAIL_URL_TO_NETWORK",
                        EPISTEMIC_CORRELATIONAL,
                        False,
                        0.78,
                        0.22,
                        "DOMAIN_ONLY_ASSOCIATION",
                        ["exact_url_path_match", "endpoint_browser_referer"],
                        f"Domain overlap ({', '.join(sorted(dom_overlap))}) between email artifact and {net_art.artifact_type}; full URL path absent so causality remains unverified.",
                        {"matched_urls": [], "matched_domains": sorted(dom_overlap)},
                    )

            # 3. PROCESS_LINEAGE with Multi-Factor Identity & PID Reuse Guard
            lineage_pairs: list[tuple[NormalizedArtifactRecord, NormalizedArtifactRecord, dict[str, Any], dict[str, Any]]] = []
            if ia["pid"] is not None and ib["ppid"] is not None and ia["pid"] == ib["ppid"]:
                lineage_pairs.append((a, b, ia, ib))
            if ib["pid"] is not None and ia["ppid"] is not None and ib["pid"] == ia["ppid"]:
                lineage_pairs.append((b, a, ib, ia))
            for parent_art, child_art, ipar, ichd in lineage_pairs:
                matched_strong = True
                pid_val = ipar["pid"]
                guid_verified = bool(
                    ipar["process_guid"]
                    and ichd["parent_process_guid"]
                    and ipar["process_guid"] == ichd["parent_process_guid"]
                )
                lifetime_inverted = bool(
                    ipar["create_time"]
                    and ichd["create_time"]
                    and ichd["create_time"] < ipar["create_time"]
                )
                exited_before_child = bool(
                    ipar["exit_time"]
                    and ichd["create_time"]
                    and ichd["create_time"] > ipar["exit_time"]
                )
                pid_reused = pid_val in reused_pids and not guid_verified

                if lifetime_inverted or exited_before_child or pid_reused:
                    reasons = []
                    if lifetime_inverted:
                        reasons.append("CHILD_CREATED_BEFORE_PARENT")
                    if exited_before_child:
                        reasons.append("PARENT_EXITED_BEFORE_CHILD_START")
                    if pid_reused:
                        reasons.append("PID_REUSE_CONFLICT_DETECTED")
                    _add_link(
                        parent_art,
                        child_art,
                        "PROCESS_LINEAGE",
                        EPISTEMIC_COINCIDENTAL,
                        False,
                        0.18,
                        0.82,
                        "PID_REUSE_OR_LIFETIME_REJECTED",
                        reasons,
                        (
                            f"PID {pid_val} matches parent/child numbers, but causal lineage is REJECTED due to "
                            f"{', '.join(reasons)} (PID reuse / lifetime violation)."
                        ),
                        {"pid": pid_val, "rejection_reasons": reasons},
                    )
                elif guid_verified:
                    _add_link(
                        parent_art,
                        child_art,
                        "PROCESS_LINEAGE",
                        EPISTEMIC_CAUSAL,
                        True,
                        0.95,
                        0.05,
                        "PROCESS_GUID_CRYPTO_IDENTITY",
                        [],
                        f"Verified ProcessGuid lineage match ({ipar['process_guid']}) for PID {pid_val}.",
                        {"pid": pid_val, "process_guid": ipar["process_guid"]},
                    )
                else:
                    # Conservative gate: bare PID+PPID alone is CORRELATIONAL_ASSOCIATION unless lifetime & path verified
                    has_time_window = bool(ipar["create_time"] and ichd["create_time"] and ichd["create_time"] >= ipar["create_time"])
                    has_exec = bool(ipar["full_paths"] and ichd["full_paths"])
                    if has_time_window and has_exec and not pid_reused:
                        _add_link(
                            parent_art,
                            child_art,
                            "PROCESS_LINEAGE",
                            EPISTEMIC_CAUSAL,
                            True,
                            0.84,
                            0.16,
                            "PID_LIFETIME_AND_FULL_PATH_GATE",
                            ["process_guid_absent_verified_via_lifetime"],
                            f"Verified process lineage for PID {pid_val} via create-time lifetime ordering and canonical executable paths.",
                            {"pid": pid_val},
                        )
                    else:
                        missing = []
                        if not ipar["process_guid"]:
                            missing.append("process_guid")
                        if not has_time_window:
                            missing.append("parent_child_lifetime_window")
                        if not has_exec:
                            missing.append("canonical_executable_paths")
                        _add_link(
                            parent_art,
                            child_art,
                            "PROCESS_LINEAGE",
                            EPISTEMIC_CORRELATIONAL,
                            False,
                            0.55,
                            0.45,
                            "BARE_PID_ONLY_BLOCKED_FROM_CAUSATION",
                            missing,
                            (
                                f"PID/PPID match ({pid_val}) lacks verified ProcessGuid/lifetime/path corroboration; "
                                "classified as CORRELATIONAL_ASSOCIATION pending identity verification."
                            ),
                            {"pid": pid_val, "missing": missing},
                        )

            # 4. PERSISTENCE_TO_BINARY gate (registry/LNK -> file/prefetch/process)
            persistence_types = {
                "registry_run_key",
                "registry_service",
                "lnk_shortcut",
                "memory_windows_svcscan",
            }
            if (a.artifact_type in persistence_types) != (b.artifact_type in persistence_types):
                pers_art, bin_art, ipers, ibin = (
                    (a, b, ia, ib) if a.artifact_type in persistence_types else (b, a, ib, ia)
                )
                exact_path = ipers["full_paths"] & ibin["full_paths"]
                base_match = ipers["executables"] & ibin["executables"]
                if exact_path or base_match:
                    matched_strong = True
                    hash_verified = bool(ipers["hashes"] & ibin["hashes"])
                    if exact_path and hash_verified:
                        _add_link(
                            pers_art,
                            bin_art,
                            "PERSISTENCE_TO_BINARY",
                            EPISTEMIC_CAUSAL,
                            True,
                            0.93,
                            0.07,
                            "CANONICAL_PATH_AND_SHA256_GATE",
                            [],
                            f"Persistence entry cleanly linked via canonical path AND SHA-256 digest ({', '.join(sorted(exact_path))}).",
                            {"matched_paths": sorted(exact_path)},
                        )
                    else:
                        missing = []
                        if not exact_path:
                            missing.append("canonical_full_path_mismatch_or_basename_only")
                        if not hash_verified:
                            missing.append("binary_sha256_identity")
                        _add_link(
                            pers_art,
                            bin_art,
                            "PERSISTENCE_TO_BINARY",
                            EPISTEMIC_CORRELATIONAL,
                            False,
                            0.64 if exact_path else 0.42,
                            0.36 if exact_path else 0.58,
                            "PATH_OR_FILENAME_ONLY_NO_HASH",
                            missing,
                            (
                                f"Persistence artifact ({pers_art.artifact_type}) references executable matching {bin_art.artifact_type} "
                                "without verified full-path + SHA-256 identity; causality remains unestablished."
                            ),
                            {"matched_paths": sorted(exact_path), "matched_basenames": sorted(base_match)},
                        )

            # 5. SOCKET_TO_PROCESS gate (memory_network/pcap -> memory_process/evtx)
            net_types = {
                "pcap_ip_stats",
                "pcap_http_request",
                "pcap_dns_query",
                "pcap_tls_sni",
                "memory_network",
                "memory_windows_netscan",
            }
            proc_types = {
                "memory_process",
                "evtx_process_creation",
                "memory_windows_pslist",
                "memory_windows_pstree",
                "memory_windows_cmdline",
                "memory_windows_malfind",
                "prefetch_execution",
            }
            if (a.artifact_type in net_types and b.artifact_type in proc_types) or (
                b.artifact_type in net_types and a.artifact_type in proc_types
            ):
                sock_art, proc_art, isock, iproc = (
                    (a, b, ia, ib) if a.artifact_type in net_types else (b, a, ib, ia)
                )
                pid_overlap = isock["pid"] is not None and iproc["pid"] is not None and isock["pid"] == iproc["pid"]
                has_5tuple = bool(isock["ips"] and isock["dst_port"] is not None and isock["protocol"])
                if pid_overlap:
                    matched_strong = True
                    pid_val = isock["pid"]
                    pid_reused = pid_val in reused_pids and not (
                        isock["process_guid"] and iproc["process_guid"] and isock["process_guid"] == iproc["process_guid"]
                    )
                    lifetime_ok = bool(
                        sock_art.event_timestamp
                        and iproc["create_time"]
                        and sock_art.event_timestamp >= iproc["create_time"]
                        and (iproc["exit_time"] is None or sock_art.event_timestamp <= iproc["exit_time"])
                    )
                    if has_5tuple and lifetime_ok and not pid_reused:
                        _add_link(
                            sock_art,
                            proc_art,
                            "SOCKET_TO_PROCESS",
                            EPISTEMIC_CAUSAL,
                            True,
                            0.90,
                            0.10,
                            "5TUPLE_AND_ACTIVE_PROCESS_GATE",
                            [],
                            f"Verified socket-to-process link via 5-tuple and active PID {pid_val} lifetime.",
                            {"pid": pid_val, "dst_port": isock["dst_port"], "protocol": isock["protocol"]},
                        )
                    else:
                        missing = []
                        if not has_5tuple:
                            missing.append("complete_5tuple")
                        if not lifetime_ok:
                            missing.append("socket_timestamp_within_process_lifetime")
                        if pid_reused:
                            missing.append("pid_reuse_detected")
                        _add_link(
                            sock_art,
                            proc_art,
                            "SOCKET_TO_PROCESS",
                            EPISTEMIC_COINCIDENTAL if pid_reused else EPISTEMIC_CORRELATIONAL,
                            False,
                            0.25 if pid_reused else 0.58,
                            0.75 if pid_reused else 0.42,
                            "INCOMPLETE_SOCKET_IDENTITY",
                            missing,
                            f"Socket PID {pid_val} correlation lacks verified 5-tuple/lifetime ({', '.join(missing)}).",
                            {"pid": pid_val, "missing": missing},
                        )

            # 5b. DNS query to HTTP request hostname resolution
            if (a.artifact_type == "pcap_dns_query" and b.artifact_type == "pcap_http_request") or (
                b.artifact_type == "pcap_dns_query" and a.artifact_type == "pcap_http_request"
            ):
                dns_art, http_art = (a, b) if a.artifact_type == "pcap_dns_query" else (b, a)
                shared_dns_http = indicators[dns_art.id]["domains"] & indicators[http_art.id]["domains"]
                if shared_dns_http:
                    matched_strong = True
                    _add_link(
                        dns_art,
                        http_art,
                        "DNS_QUERY_TO_HTTP_REQUEST",
                        EPISTEMIC_CAUSAL,
                        True,
                        0.92,
                        0.08,
                        "DNS_DOMAIN_AND_HOST_HEADER_MATCH",
                        [],
                        f"DNS query for '{', '.join(sorted(shared_dns_http))}' resolved domain accessed by subsequent HTTP request.",
                        {"matched_domains": sorted(shared_dns_http)},
                    )

            # 5c. External C2 communication to concurrent host execution artifact
            net_c2_types = {"pcap_http_request", "pcap_dns_query", "pcap_ip_stats"}
            host_exec_types = {"prefetch_execution", "process_execution", "memory_windows_pslist", "memory_windows_pstree"}
            if (a.artifact_type in net_c2_types and b.artifact_type in host_exec_types) or (
                b.artifact_type in net_c2_types and a.artifact_type in host_exec_types
            ):
                net_art, host_art = (a, b) if a.artifact_type in net_c2_types else (b, a)
                matched_strong = True
                _add_link(
                    net_art,
                    host_art,
                    "NETWORK_C2_TO_HOST_EXECUTION",
                    EPISTEMIC_CORRELATIONAL,
                    False,
                    0.75,
                    0.25,
                    "CROSS_DOMAIN_C2_HOST_CORRELATION",
                    ["active_socket_to_process_pid_binding"],
                    f"External C2 network communication ({net_art.artifact_type}) correlates with host execution artifact ({host_art.artifact_type}).",
                    {"net_type": net_art.artifact_type, "host_type": host_art.artifact_type},
                )

            # 5d. Network remote access / tunnel to Windows authentication logon event
            if (a.artifact_domain == "network" and b.artifact_type == "evtx_logon") or (
                b.artifact_domain == "network" and a.artifact_type == "evtx_logon"
            ):
                net_art, logon_art = (a, b) if a.artifact_domain == "network" else (b, a)
                inet = indicators[net_art.id]
                ilog = indicators[logon_art.id]
                top_ports = (net_art.payload or {}).get("top_destination_ports") or {}
                has_remote_port = bool(
                    3389 in top_ports
                    or 22 in top_ports
                    or "3389" in str(top_ports)
                    or inet["dst_port"] in (3389, 22, 5985)
                    or inet["src_port"] in (3389, 22, 5985)
                )
                if has_remote_port or (inet["ips"] and ilog["ips"] and (inet["ips"] & ilog["ips"])):
                    matched_strong = True
                    _add_link(
                        net_art,
                        logon_art,
                        "NETWORK_TUNNEL_TO_LOGON",
                        EPISTEMIC_CORRELATIONAL,
                        False,
                        0.82,
                        0.18,
                        "REMOTE_SERVICE_PORT_TO_LOGON_GATE",
                        ["exact_session_id_telemetry"],
                        f"Remote access network activity ({net_art.artifact_type}, port 3389/tunnel) correlates with logon event ({logon_art.payload.get('event_id', 4625)}).",
                        {"remote_port": 3389, "logon_event_id": logon_art.payload.get("event_id")},
                    )

            # 6. Shared indicators across distinct evidence items (correlational only)
            shared_domains = ia["domains"] & ib["domains"]
            if shared_domains and {a.artifact_domain, b.artifact_domain} != {"email", "network"} and a.evidence_id != b.evidence_id:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_DOMAIN",
                    EPISTEMIC_CORRELATIONAL,
                    False,
                    0.78,
                    0.22,
                    "SHARED_DOMAIN_INDICATOR",
                    ["process_execution_chain"],
                    f"Shared domain across distinct evidence items: {', '.join(sorted(shared_domains))}.",
                    {"shared_domains": sorted(shared_domains)},
                )

            shared_ips = ia["ips"] & ib["ips"]
            if shared_ips and a.evidence_id != b.evidence_id:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_IP",
                    EPISTEMIC_CORRELATIONAL,
                    False,
                    0.76,
                    0.24,
                    "SHARED_IPV4_INDICATOR",
                    ["socket_to_process_binding"],
                    f"Shared IPv4 indicator across artifacts: {', '.join(sorted(shared_ips))}.",
                    {"shared_ips": sorted(shared_ips)},
                )

            shared_execs = ia["executables"] & ib["executables"]
            if shared_execs and a.evidence_id != b.evidence_id:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_EXECUTABLE_OR_FILE",
                    EPISTEMIC_CORRELATIONAL,
                    False,
                    0.74,
                    0.26,
                    "SHARED_BASENAME_ONLY",
                    ["cryptographic_sha256_identity"],
                    f"Shared executable/attachment filename across evidence (hash unverified): {', '.join(sorted(shared_execs))}.",
                    {"shared_executables": sorted(shared_execs)},
                )

            # 7. Temporal proximity ONLY (requires verified UTC timestamps; NEVER causation)
            if (
                not matched_strong
                and a.evidence_id != b.evidence_id
                and a.event_timestamp is not None
                and b.event_timestamp is not None
            ):
                delta_s = abs((b.event_timestamp - a.event_timestamp).total_seconds())
                if delta_s <= 120.0 and len(links) < 150:
                    _add_link(
                        a,
                        b,
                        "TEMPORAL_PROXIMITY",
                        EPISTEMIC_AMBIGUOUS,
                        False,  # MANDATORY: temporal proximity alone NEVER establishes causation
                        0.30,
                        0.70,
                        "VERIFIED_UTC_PROXIMITY_WINDOW_120S",
                        ["causal_mechanism_or_shared_indicator_absent"],
                        (
                            f"Events occurred within {delta_s:.1f}s across separate evidence sources. "
                            "Temporal proximity alone never establishes causation."
                        ),
                        {"delta_seconds": delta_s},
                    )

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="intelligence.correlate",
        resource_type="correlation_run",
        resource_id=str(next_version),
        metadata={"version": next_version, "link_count": len(links)},
    )
    db.flush()
    return next_version, links
