from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import User
from app.schemas.investigation import CorrelationLinkRead
from app.schemas.sis import AssistantQueryRequest, AssistantQueryResponse
from app.services.audit_service import record_audit_event
from app.services.case_access import get_authorized_case
from app.services.correlation_service import compute_case_correlations
from app.services.graph_service import build_investigation_graph, export_case_cypher
from app.services.rag_service import index_case_into_rag
from app.services.sis_service import answer_investigator_question, build_case_xai_dossier


router = APIRouter(tags=["intelligence"])


@router.post("/cases/{case_id}/correlate")
def run_correlation(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    version, links = compute_case_correlations(db, case=case, actor=current_user)
    db.commit()
    return {
        "version": version,
        "count": len(links),
        "links": [CorrelationLinkRead.model_validate(l) for l in links],
    }


@router.get("/cases/{case_id}/graph")
def get_investigation_graph(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return build_investigation_graph(db, case=case)


@router.get("/cases/{case_id}/graph/cypher")
def export_investigation_graph_cypher(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Export case knowledge graph as idempotent Neo4j Cypher MERGE statements."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    out = export_case_cypher(db, case=case)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="graph.cypher_export",
        resource_type="case_graph",
        resource_id=case.id,
        metadata={"node_count": out["node_count"], "edge_count": out["edge_count"]},
    )
    db.commit()
    return out


@router.post("/cases/{case_id}/rag/index")
def trigger_rag_index(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    res = index_case_into_rag(db, case=case)
    db.commit()
    return res


@router.get("/cases/{case_id}/xai/dossier")
def get_case_xai_dossier(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return full evidence-anchored XAI dossier uniting epistemic classifications, findings, proof chains, and limitations."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    return build_case_xai_dossier(db, case=case)


@router.post("/cases/{case_id}/assistant/query", response_model=AssistantQueryResponse)
def query_assistant(
    case_id: str,
    req: AssistantQueryRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    res = answer_investigator_question(
        db,
        case=case,
        question=req.question,
        conversation_history=req.conversation_history,
        allow_llm=req.allow_llm,
    )
    citations = res.get("citations", [])
    ev_ids = sorted(
        {
            eid.strip()
            for c in citations
            for eid in str(c.get("evidence_id") or "").split(",")
            if eid.strip()
        }
    )
    lims = list(res.get("limitations") or [])
    if not res.get("grounded") and not lims:
        lims = ["No matching indexed evidence chunks found for this query."]
    return AssistantQueryResponse(
        answer=res["answer"],
        grounded_evidence_ids=ev_ids,
        retrieval_trace=citations,
        limitations=lims,
        inference_used=bool(res.get("inference_used", False)),
        provider=res.get("provider"),
        mode=str(res.get("mode") or "deterministic"),
        sis_version=res.get("sis_version"),
        recommended_xai_targets=list(res.get("recommended_xai_targets") or []),
    )

