from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any
from urllib.parse import urlparse
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entities import Case, CorrelationLink, NormalizedArtifactRecord, User
from app.services.audit_service import record_audit_event


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _extract_indicators(art: NormalizedArtifactRecord) -> dict[str, set[str]]:
    payload = art.payload or {}
    domains: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    hashes: set[str] = set()
    executables: set[str] = set()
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

    if payload.get("sha256"):
        hashes.add(str(payload["sha256"]).lower())
    for att in payload.get("attachments") or []:
        if att.get("sha256"):
            hashes.add(str(att["sha256"]).lower())
        if att.get("filename"):
            executables.add(str(att["filename"]).lower().split("\\")[-1].split("/")[-1])

    for key in ("process_name", "new_process_name", "target", "executable", "ImageFileName"):
        val = payload.get(key)
        if val:
            base = str(val).replace("/", "\\").split("\\")[-1].lower().strip()
            if base:
                executables.add(base)

    for key in ("target_username", "user", "from"):
        val = payload.get(key)
        if val:
            users.add(str(val).lower().strip())

    return {
        "domains": domains,
        "urls": urls,
        "ips": ips,
        "hashes": hashes,
        "executables": executables,
        "users": users,
    }


def compute_case_correlations(db: Session, *, case: Case, actor: User) -> tuple[int, list[CorrelationLink]]:
    """
    Deterministically correlate extracted normalized artifacts within a single case.
    Strictly maintains provenance and enforces `causation_established=False` when two
    events are linked solely by temporal proximity.
    """
    next_version = (
        db.execute(
            select(func.coalesce(func.max(CorrelationLink.version), 0)).where(
                CorrelationLink.case_id == case.id
            )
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
    links: list[CorrelationLink] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_link(
        a: NormalizedArtifactRecord,
        b: NormalizedArtifactRecord,
        link_type: str,
        causation: bool,
        confidence: float,
        rationale: str,
        meta: dict[str, Any],
    ) -> None:
        key = (min(a.id, b.id), max(a.id, b.id), link_type)
        if key in seen_edges:
            return
        seen_edges.add(key)
        rec = CorrelationLink(
            id=str(uuid.uuid4()),
            organization_id=case.organization_id,
            case_id=case.id,
            version=next_version,
            source_artifact_id=a.id,
            target_artifact_id=b.id,
            link_type=link_type,
            causation_established=causation,
            confidence=confidence,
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

            shared_hashes = ia["hashes"] & ib["hashes"]
            if shared_hashes:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_HASH",
                    True,
                    0.98,
                    f"Exact SHA-256 hash match across artifacts: {', '.join(sorted(shared_hashes))}.",
                    {"shared_hashes": sorted(shared_hashes)},
                )

            # Phishing email URL -> network DNS / HTTP request
            if {a.artifact_domain, b.artifact_domain} == {"email", "network"}:
                url_overlap = ia["urls"] & ib["urls"]
                dom_overlap = ia["domains"] & ib["domains"]
                if url_overlap or dom_overlap:
                    matched_strong = True
                    email_art = a if a.artifact_domain == "email" else b
                    net_art = b if email_art is a else a
                    _add_link(
                        email_art,
                        net_art,
                        "EMAIL_URL_TO_NETWORK",
                        True,
                        0.92 if url_overlap else 0.85,
                        (
                            f"Email-embedded URL/domain ({', '.join(sorted(url_overlap or dom_overlap))}) "
                            f"observed in captured network traffic ({net_art.artifact_type})."
                        ),
                        {"matched_urls": sorted(url_overlap), "matched_domains": sorted(dom_overlap)},
                    )

            shared_domains = ia["domains"] & ib["domains"]
            if shared_domains and {a.artifact_domain, b.artifact_domain} != {"email", "network"} and a.evidence_id != b.evidence_id:
                matched_strong = True
                _add_link(
                    a,
                    b,
                    "SHARED_DOMAIN",
                    False,
                    0.78,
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
                    False,
                    0.76,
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
                    False,
                    0.82,
                    f"Shared executable/attachment filename across evidence: {', '.join(sorted(shared_execs))}.",
                    {"shared_executables": sorted(shared_execs)},
                )

            # Temporal proximity ONLY (strictly never sets causation_established=True)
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
                        False,  # MANDATORY: proximity does NOT equal causation
                        0.35,
                        (
                            f"Events occurred within {delta_s:.1f}s across separate evidence sources. "
                            "Temporal proximity does not establish causation."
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
