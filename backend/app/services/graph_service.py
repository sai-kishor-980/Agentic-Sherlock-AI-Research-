import os
import re
from typing import Any
from urllib.parse import urlparse

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    Case,
    CorrelationLink,
    EvidenceItem,
    NormalizedArtifactRecord,
)


def build_investigation_graph(db: Session, *, case: Case) -> dict[str, Any]:
    """
    Construct the persistent multi-layer forensic investigation graph (NetworkX)
    with optional Neo4j Bolt synchronization when NEO4J_ENABLED=1 and Bolt is reachable.
    Nodes and edges preserve explicit evidence provenance and causation flags.
    """
    settings = get_settings()
    g = nx.MultiDiGraph()

    case_node_id = f"case:{case.id}"
    g.add_node(
        case_node_id,
        label=f"{case.case_number}: {case.title}",
        kind="Case",
        scenario=case.scenario_type.value,
    )

    evidence_items = list(
        db.execute(
            select(EvidenceItem).where(
                EvidenceItem.case_id == case.id,
                EvidenceItem.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )
    for ev in evidence_items:
        nid = f"evidence:{ev.id}"
        g.add_node(
            nid,
            label=f"{ev.evidence_uid} ({ev.filename})",
            kind="Evidence",
            evidence_id=ev.id,
            sha256=ev.sha256,
            evidence_type=ev.detected_type,
        )
        g.add_edge(case_node_id, nid, relation="HAS_EVIDENCE", causation_established=True, evidence_ids=[ev.id])

    # Fetch latest correlation links first so we guarantee all correlated artifacts are included in the graph
    latest_ver = max(
        (c.version for c in db.execute(select(CorrelationLink).where(CorrelationLink.case_id == case.id)).scalars().all()),
        default=0,
    )
    corrs: list[CorrelationLink] = []
    correlated_artifact_ids: set[str] = set()
    if latest_ver > 0:
        corrs = list(
            db.execute(
                select(CorrelationLink).where(
                    CorrelationLink.case_id == case.id,
                    CorrelationLink.version == latest_ver,
                )
            )
            .scalars()
            .all()
        )
        for c in corrs:
            correlated_artifact_ids.add(c.source_artifact_id)
            correlated_artifact_ids.add(c.target_artifact_id)

    all_artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord).where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )

    # Prioritize: 1) all correlated artifacts, 2) artifacts with timestomp or anomaly, 3) representative samples per domain
    priority_artifacts: list[NormalizedArtifactRecord] = []
    other_artifacts: list[NormalizedArtifactRecord] = []
    for art in all_artifacts:
        payload = art.payload or {}
        time_prov = payload.get("_time_provenance") or {}
        if art.id in correlated_artifact_ids or time_prov.get("is_timestomp_suspect"):
            priority_artifacts.append(art)
        else:
            other_artifacts.append(art)

    # Cap background artifacts to avoid client freeze while guaranteeing all threat chain nodes are present
    selected_artifacts = priority_artifacts + other_artifacts[:max(0, 250 - len(priority_artifacts))]

    for art in selected_artifacts:
        aid = f"artifact:{art.id}"
        is_corr = art.id in correlated_artifact_ids
        g.add_node(
            aid,
            label=f"[{art.artifact_domain}] {art.artifact_type}",
            kind="Artifact",
            domain=art.artifact_domain,
            artifact_type=art.artifact_type,
            summary=art.summary,
            evidence_id=art.evidence_id,
            timestamp=art.event_timestamp.isoformat() if art.event_timestamp else None,
            is_correlated=is_corr,
        )
        g.add_edge(
            f"evidence:{art.evidence_id}",
            aid,
            relation="YIELDED_ARTIFACT",
            edge_type="evidence_yield",
            is_correlation=False,
            causation_established=True,
            evidence_ids=[art.evidence_id],
        )

        payload = art.payload or {}
        entities: list[tuple[str, str]] = []
        if payload.get("from"):
            entities.append(("EmailAddress", str(payload["from"])))
        for url in payload.get("urls") or []:
            entities.append(("URL", str(url)))
            host = urlparse(str(url)).hostname
            if host:
                entities.append(("Domain", host.lower()))
        if payload.get("full_url"):
            entities.append(("URL", str(payload["full_url"])))
        for k in ("query", "host", "sni_server_name"):
            if payload.get(k):
                entities.append(("Domain", str(payload[k]).lower().rstrip(".")))
        for k in ("src_ip", "dst_ip", "source_ip"):
            if payload.get(k):
                entities.append(("IP", str(payload[k])))
        for conv in payload.get("conversations") or []:
            conv_str = conv.get("conversation", "") if isinstance(conv, dict) else str(conv)
            for tok in conv_str.replace("<->", " ").replace("->", " ").split():
                if tok.count(".") == 3:
                    entities.append(("IP", tok.split(":")[0]))
        for k in ("target_username", "user"):
            if payload.get(k):
                entities.append(("User", str(payload[k])))
        for k in ("process_name", "new_process_name", "target", "executable", "ImageFileName"):
            if payload.get(k):
                entities.append(("HostArtifact", str(payload[k])))
        for att in payload.get("attachments") or []:
            if att.get("filename"):
                entities.append(("File", str(att["filename"])))
            if att.get("sha256"):
                entities.append(("SHA256", str(att["sha256"])))

        for ekind, eval_str in entities:
            eid = f"entity:{ekind}:{eval_str}"
            if not g.has_node(eid):
                g.add_node(
                    eid,
                    label=eval_str,
                    kind="Entity",
                    entity_type=ekind,
                    value=eval_str,
                    is_correlated=is_corr,
                )
            elif is_corr:
                g.nodes[eid]["is_correlated"] = True
            g.add_edge(
                aid,
                eid,
                relation=f"MENTIONS_{ekind.upper()}",
                edge_type="entity_mention",
                is_correlation=False,
                causation_established=True,
                evidence_ids=[art.evidence_id],
            )

    if corrs:
        for c in corrs:
            g.add_edge(
                f"artifact:{c.source_artifact_id}",
                f"artifact:{c.target_artifact_id}",
                relation=c.link_type,
                edge_type="correlation",
                is_correlation=True,
                epistemic_label=c.epistemic_label,
                causation_established=c.causation_established,
                confidence=c.confidence,
                uncertainty_score=c.uncertainty_score,
                matching_method=c.matching_method,
                missing_factors=c.missing_factors,
                rationale=c.rationale,
                evidence_ids=c.supporting_evidence_ids,
            )

    undirected = g.to_undirected()
    centrality = nx.degree_centrality(undirected) if g.number_of_nodes() > 1 else {}
    top_entities = [
        {"node_id": nid, "label": g.nodes[nid].get("label", nid), "kind": g.nodes[nid].get("kind"), "centrality": round(score, 4)}
        for nid, score in sorted(centrality.items(), key=lambda x: x[1], reverse=True)
        if nid.startswith("entity:")
    ][:10]

    # Neo4j optional persistence
    neo4j_status = "SKIPPED (NEO4J_ENABLED not set; using NetworkX investigation graph)"
    if os.environ.get("NEO4J_ENABLED", "0") == "1":
        try:
            from neo4j import GraphDatabase  # type: ignore

            driver = GraphDatabase.driver(
                settings.neo4j_uri,
                auth=(settings.neo4j_user, settings.neo4j_password),
                connection_timeout=2.0,
            )
            with driver.session(database=settings.neo4j_database) as session:
                session.run(
                    "MERGE (c:Case {id: $id}) SET c.case_number=$num, c.title=$title",
                    id=case.id,
                    num=case.case_number,
                    title=case.title,
                )
                for nid, attrs in g.nodes(data=True):
                    if nid == case_node_id:
                        continue
                    session.run(
                        "MERGE (n:GraphNode {uid: $uid, case_id: $cid}) SET n.label=$label, n.kind=$kind",
                        uid=nid,
                        cid=case.id,
                        label=str(attrs.get("label", nid))[:200],
                        kind=str(attrs.get("kind", "Node")),
                    )
                for u, v, attrs in g.edges(data=True):
                    session.run(
                        """
                        MATCH (a {uid: $u, case_id: $cid}), (b {uid: $v, case_id: $cid})
                        MERGE (a)-[r:LINK {relation: $rel}]->(b)
                        SET r.causation = $caus
                        """,
                        u=u,
                        v=v,
                        cid=case.id,
                        rel=str(attrs.get("relation", "LINK")),
                        caus=bool(attrs.get("causation_established", False)),
                    )
            driver.close()
            neo4j_status = "SYNCHRONIZED"
        except Exception as exc:
            neo4j_status = f"UNREACHABLE ({exc}); NetworkX graph active"

    nodes_out = [{"id": nid, **attrs} for nid, attrs in g.nodes(data=True)]
    edges_out = [
        {"id": f"e-{idx}", "source": u, "target": v, **attrs}
        for idx, (u, v, attrs) in enumerate(g.edges(data=True))
    ]
    return {
        "case_id": case.id,
        "neo4j_status": neo4j_status,
        "node_count": len(nodes_out),
        "edge_count": len(edges_out),
        "top_entities": top_entities,
        "nodes": nodes_out,
        "edges": edges_out,
    }


def _cypher_escape(value: Any) -> str:
    s = str(value if value is not None else "")
    return s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", " ").replace("\r", " ")


def export_case_cypher(db: Session, *, case: Case) -> dict[str, Any]:
    """Generate idempotent Neo4j Cypher MERGE script encoding epistemic correlation properties."""
    graph = build_investigation_graph(db, case=case)
    lines: list[str] = [
        f"// Agentic Sherlock AI — Case {case.case_number} ({case.id}) Epistemic Graph Export",
        "// Safe idempotent MERGE script for Neo4j Browser / cypher-shell",
        "",
    ]
    for node in graph["nodes"]:
        nid = _cypher_escape(node["id"])
        kind = re.sub(r"[^A-Za-z0-9_]", "", str(node.get("kind") or "Node")) or "Node"
        label = _cypher_escape(node.get("label") or nid)
        extra_parts = [f"uid: '{nid}'", f"case_id: '{_cypher_escape(case.id)}'", f"label: '{label}'"]
        if node.get("domain"):
            extra_parts.append(f"domain: '{_cypher_escape(node['domain'])}'")
        if node.get("sha256"):
            extra_parts.append(f"sha256: '{_cypher_escape(node['sha256'])}'")
        if node.get("timestamp"):
            extra_parts.append(f"timestamp: '{_cypher_escape(node['timestamp'])}'")
        lines.append(f"MERGE (n:{kind} {{uid: '{nid}', case_id: '{_cypher_escape(case.id)}'}}) SET n += {{{', '.join(extra_parts)}}};")

    lines.append("")
    for edge in graph["edges"]:
        src = _cypher_escape(edge["source"])
        dst = _cypher_escape(edge["target"])
        rel = re.sub(r"[^A-Za-z0-9_]", "_", str(edge.get("relation") or "LINKED_TO")).upper()
        caus = "true" if edge.get("causation_established") else "false"
        epistemic = _cypher_escape(edge.get("epistemic_label") or ("CAUSAL_DEPENDENCY" if edge.get("causation_established") else "CORRELATIONAL_ASSOCIATION"))
        conf = float(edge.get("confidence", 0.5) or 0.5)
        unc = float(edge.get("uncertainty_score", 1.0 - conf) or 0.0)
        lines.append(
            f"MATCH (a {{uid: '{src}', case_id: '{_cypher_escape(case.id)}'}}), "
            f"(b {{uid: '{dst}', case_id: '{_cypher_escape(case.id)}'}}) "
            f"MERGE (a)-[r:{rel}]->(b) "
            f"SET r.causation_established = {caus}, r.epistemic_label = '{epistemic}', "
            f"r.confidence = {conf:.3f}, r.uncertainty_score = {unc:.3f};"
        )

    cypher_script = "\n".join(lines) + "\n"
    return {
        "case_id": case.id,
        "case_number": case.case_number,
        "node_count": graph["node_count"],
        "edge_count": graph["edge_count"],
        "statement_count": graph["node_count"] + graph["edge_count"],
        "cypher": cypher_script,
    }
