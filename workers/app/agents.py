from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import json
from typing import Any, Callable
import uuid

from workers.app.schemas import AgentFinding, DomainAgentOutput


@dataclass(frozen=True)
class AgentSpec:
    agent_name: str
    display_name: str
    adapter_name: str
    domain_scopes: tuple[str, ...]
    system_prompt: str


FIVE_FORENSIC_AGENTS: dict[str, AgentSpec] = {
    "network_agent": AgentSpec(
        agent_name="network_agent",
        display_name="Network Analysis Agent",
        adapter_name="network",
        domain_scopes=("network",),
        system_prompt=(
            "You are the Network Analysis Agent in H-MACFR (Agentic Sherlock AI). "
            "Analyze ONLY provided PCAP/DNS/HTTP/TLS/connection artifacts. "
            "Cite exact artifact_id and evidence_id for every claim. Distinguish observed network traffic from causal conclusions. "
            "Return strict JSON matching {findings, entities, unknowns, alternative_explanations}."
        ),
    ),
    "memory_agent": AgentSpec(
        agent_name="memory_agent",
        display_name="Memory Analysis Agent",
        adapter_name="memory",
        domain_scopes=("memory",),
        system_prompt=(
            "You are the Memory Analysis Agent in H-MACFR (Agentic Sherlock AI). "
            "Analyze ONLY provided volatile memory artifacts (processes, DLLs, handles, netscan, cmdline, malfind). "
            "Cite exact artifact_id and evidence_id for every claim. Never speculate beyond memory observations. "
            "Return strict JSON matching {findings, entities, unknowns, alternative_explanations}."
        ),
    ),
    "disk_agent": AgentSpec(
        agent_name="disk_agent",
        display_name="Disk Forensics Agent",
        adapter_name="disk",
        domain_scopes=("disk", "email"),
        system_prompt=(
            "You are the Disk Forensics Agent in H-MACFR (Agentic Sherlock AI). "
            "Analyze ONLY provided filesystem, MFT, Prefetch, LNK, Jump List, Recycle Bin, browser, and stored email artifacts. "
            "Cite exact artifact_id and evidence_id for every finding. "
            "Return strict JSON matching {findings, entities, unknowns, alternative_explanations}."
        ),
    ),
    "logs_agent": AgentSpec(
        agent_name="logs_agent",
        display_name="Log Analysis Agent",
        adapter_name="logs",
        domain_scopes=("logs",),
        system_prompt=(
            "You are the Log Analysis Agent in H-MACFR (Agentic Sherlock AI). "
            "Analyze ONLY provided EVTX, Sysmon, authentication, process creation, PowerShell, RDP, and service logs. "
            "Cite exact artifact_id and evidence_id for every claim. "
            "Return strict JSON matching {findings, entities, unknowns, alternative_explanations}."
        ),
    ),
    "registry_agent": AgentSpec(
        agent_name="registry_agent",
        display_name="Registry Analysis Agent",
        adapter_name="registry",
        domain_scopes=("registry",),
        system_prompt=(
            "You are the Registry Analysis Agent in H-MACFR (Agentic Sherlock AI). "
            "Analyze ONLY provided Windows Registry hive artifacts (Run keys, Services, USBSTOR, BAM, UserAssist, SAM). "
            "Cite exact artifact_id and evidence_id for every claim. "
            "Return strict JSON matching {findings, entities, unknowns, alternative_explanations}."
        ),
    ),
}


def extract_deterministic_facts(spec: AgentSpec, artifacts: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Build strictly provenance-backed factual observations from normalized artifacts
    without inventing any LLM reasoning. Used both as structured prompt input to adapters
    and as auditable factual baseline if inference GPU is offline.
    """
    findings: list[AgentFinding] = []
    entities: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    seen_entities: set[tuple[str, str]] = set()

    def _add_entity(etype: str, value: str, art_id: str, ev_id: str) -> None:
        if not value:
            return
        key = (etype, str(value))
        if key in seen_entities:
            return
        seen_entities.add(key)
        entities.append({"type": etype, "value": str(value), "artifact_id": art_id, "evidence_id": ev_id})

    for idx, art in enumerate(artifacts):
        art_id = str(art["id"])
        ev_id = str(art["evidence_id"])
        atype = art.get("artifact_type", "")
        payload = art.get("payload") or {}
        ts = art.get("event_timestamp")
        if ts:
            timeline.append(
                {
                    "timestamp": ts,
                    "domain": art.get("artifact_domain"),
                    "artifact_type": atype,
                    "summary": art.get("summary", ""),
                    "artifact_id": art_id,
                    "evidence_id": ev_id,
                }
            )

        if atype == "email_message":
            sender = payload.get("from", "")
            subject = payload.get("subject", "")
            urls = payload.get("urls", []) or []
            atts = payload.get("attachments", []) or []
            _add_entity("email_address", sender, art_id, ev_id)
            for rcp in (payload.get("to") or "").split(","):
                if "@" in rcp:
                    _add_entity("email_address", rcp.strip(), art_id, ev_id)
            for u in urls:
                _add_entity("url", u, art_id, ev_id)
            for att in atts:
                _add_entity("file", att.get("filename", ""), art_id, ev_id)
                if att.get("sha256"):
                    _add_entity("sha256", att["sha256"], art_id, ev_id)
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title=f"Email message observed: {subject or art.get('source_filename')}",
                    statement=(
                        f"Extracted email from '{sender}' subject='{subject}' with "
                        f"{len(urls)} URL(s) and {len(atts)} attachment(s); auth={payload.get('authentication_results', '') or 'none'}."
                    ),
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=[x for x in [sender, *urls, *(a.get("filename", "") for a in atts)] if x],
                    timestamp=ts,
                )
            )
        elif atype in ("pcap_dns_query", "pcap_http_request", "pcap_tls_sni"):
            src = payload.get("src_ip", "")
            dst = payload.get("dst_ip", "")
            domain = payload.get("query") or payload.get("host") or payload.get("sni_server_name") or ""
            full_url = payload.get("full_url") or ""
            _add_entity("ip_address", src, art_id, ev_id)
            _add_entity("ip_address", dst, art_id, ev_id)
            _add_entity("domain", domain, art_id, ev_id)
            if full_url:
                _add_entity("url", full_url, art_id, ev_id)
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title=f"Network observation ({atype})",
                    statement=art.get("summary", ""),
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=[x for x in [src, dst, domain, full_url] if x],
                    timestamp=ts,
                )
            )
        elif atype == "pcap_ip_stats":
            ip_list: list[str] = []
            for conv in payload.get("conversations", []):
                if isinstance(conv, dict):
                    conv_text = conv.get("conversation", "")
                    if conv_text:
                        for tok in str(conv_text).replace("<->", " ").replace("->", " ").split():
                            if tok.count(".") == 3:
                                ip_clean = tok.split(":")[0]
                                _add_entity("ip_address", ip_clean, art_id, ev_id)
                                ip_list.append(ip_clean)
                    for key in ("src_ip", "dst_ip", "src", "dst", "ip"):
                        if conv.get(key):
                            _add_entity("ip_address", str(conv[key]), art_id, ev_id)
                            ip_list.append(str(conv[key]))
                elif isinstance(conv, str):
                    for tok in conv.replace("->", " ").replace("<->", " ").split():
                        if tok.count(".") == 3:
                            ip_clean = tok.split(":")[0]
                            _add_entity("ip_address", ip_clean, art_id, ev_id)
                            ip_list.append(ip_clean)
            for key in ("top_sources", "top_destinations", "unique_ips"):
                for entry in payload.get(key) or []:
                    ip_val = entry.get("ip") if isinstance(entry, dict) else str(entry)
                    if ip_val:
                        _add_entity("ip_address", str(ip_val), art_id, ev_id)
                        ip_list.append(str(ip_val))
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title="PCAP IP conversation summary",
                    statement=f"{art.get('summary', '')} IPs={', '.join(sorted(set(ip_list))[:12])}",
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=sorted(set(ip_list))[:20],
                    timestamp=ts,
                )
            )
        elif atype == "email_attachment":
            fname = payload.get("filename", "")
            sha = payload.get("sha256", "")
            _add_entity("file", fname, art_id, ev_id)
            if sha:
                _add_entity("sha256", sha, art_id, ev_id)
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title=f"Email attachment observed: {fname}",
                    statement=art.get("summary", ""),
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=[x for x in [fname, sha] if x],
                    timestamp=ts,
                )
            )
        elif atype.startswith("evtx_") and atype != "evtx_summary_only":
            uname = payload.get("target_username") or payload.get("user") or ""
            proc = payload.get("process_name") or payload.get("new_process_name") or ""
            ip = payload.get("source_ip") or ""
            _add_entity("user", uname, art_id, ev_id)
            _add_entity("process", proc, art_id, ev_id)
            _add_entity("ip_address", ip, art_id, ev_id)
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title=f"EventLog record ({atype})",
                    statement=art.get("summary", ""),
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=[x for x in [uname, proc, ip] if x],
                    timestamp=ts,
                )
            )
        elif atype in ("lnk_shortcut", "prefetch_execution", "registry_run_key", "registry_service", "memory_process", "memory_network"):
            target = (
                payload.get("target")
                or payload.get("executable")
                or payload.get("value")
                or payload.get("ImageFileName")
                or payload.get("Name")
                or payload.get("ForeignAddr")
                or ""
            )
            _add_entity("host_artifact", str(target), art_id, ev_id)
            findings.append(
                AgentFinding(
                    finding_id=f"{spec.agent_name}-fact-{idx + 1}",
                    title=f"Observed {atype}",
                    statement=art.get("summary", ""),
                    confidence=1.0,
                    classification="ESTABLISHED_FACT",
                    supporting_artifact_ids=[art_id],
                    supporting_evidence_ids=[ev_id],
                    entities=[str(target)] if target else [],
                    timestamp=ts,
                )
            )

    return {
        "findings": findings[:100],
        "entities": entities,
        "timeline": sorted(timeline, key=lambda x: x["timestamp"]),
        "summary": f"Observed {len(artifacts)} normalized artifact(s) across {spec.display_name} scope.",
    }


def build_agent_prompt(spec: AgentSpec, case_id: str, scenario_type: str, artifacts: list[dict[str, Any]]) -> str:
    compact = [
        {
            "artifact_id": a["id"],
            "evidence_id": a["evidence_id"],
            "domain": a["artifact_domain"],
            "type": a["artifact_type"],
            "timestamp": a.get("event_timestamp"),
            "locator": a["source_locator"],
            "summary": a["summary"],
            "payload": a["payload"],
        }
        for a in artifacts[:40]
    ]
    return (
        f"Case ID: {case_id}\nScenario Type: {scenario_type}\n"
        f"Domain Artifacts ({len(artifacts)} total, up to 40 shown):\n"
        + json.dumps(compact, default=str)
    )
