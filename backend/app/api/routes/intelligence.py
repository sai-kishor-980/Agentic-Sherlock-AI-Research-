from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import User
from app.schemas.investigation import CorrelationLinkRead
from app.schemas.sis import AssistantQueryRequest, AssistantQueryResponse
from app.services.case_access import get_authorized_case
from app.services.correlation_service import compute_case_correlations
from app.services.graph_service import build_investigation_graph
from app.services.rag_service import index_case_into_rag
from app.services.sis_service import answer_investigator_question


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


@router.post("/cases/{case_id}/assistant/query", response_model=AssistantQueryResponse)
def query_assistant(
    case_id: str,
    req: AssistantQueryRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    res = answer_investigator_question(db, case=case, question=req.question)
    citations = res.get("citations", [])
    ev_ids = sorted(
        {
            eid.strip()
            for c in citations
            for eid in str(c.get("evidence_id") or "").split(",")
            if eid.strip()
        }
    )
    lims = [] if res.get("grounded") else ["No matching indexed evidence chunks found for this query."]
    return AssistantQueryResponse(
        answer=res["answer"],
        grounded_evidence_ids=ev_ids,
        retrieval_trace=citations,
        limitations=lims,
        inference_used=False,
        provider=None,
    )

