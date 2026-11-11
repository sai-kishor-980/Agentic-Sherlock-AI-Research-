import os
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

    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord).where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )

    for art in artifacts[:300]:
        aid = f"artifact:{art.id}"
        g.add_node(
            aid,
            label=f"[{art.artifact_domain}] {art.artifact_type}",
            kind="Artifact",
            domain=art.artifact_domain,
            artifact_type=art.artifact_type,
            summary=art.summary,
            evidence_id=art.evidence_id,
            timestamp=art.event_timestamp.isoformat() if art.event_timestamp else None,
        )
        g.add_edge(
            f"evidence:{art.evidence_id}",
            aid,
            relation="YIELDED_ARTIFACT",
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
                g.add_node(eid, label=eval_str, kind="Entity", entity_type=ekind, value=eval_str)
            g.add_edge(
                aid,
                eid,
                relation=f"MENTIONS_{ekind.upper()}",
                causation_established=True,
                evidence_ids=[art.evidence_id],
            )

    latest_ver = max((c.version for c in db.execute(select(CorrelationLink).where(CorrelationLink.case_id == case.id)).scalars().all()), default=0)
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
            g.add_edge(
                f"artifact:{c.source_artifact_id}",
                f"artifact:{c.target_artifact_id}",
                relation=c.link_type,
                causation_established=c.causation_established,
                confidence=c.confidence,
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
