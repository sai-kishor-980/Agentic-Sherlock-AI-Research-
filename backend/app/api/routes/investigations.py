from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.entities import (
    AgentExecution,
    CorrelationLink,
    InvestigationJob,
    NormalizedArtifactRecord,
    User,
)
from app.schemas.investigation import (
    AgentExecutionRead,
    CorrelationLinkRead,
    JobRead,
    NormalizedArtifactRead,
    PipelineRunRequest,
)
from app.services.agent_orchestrator import run_supervisor_and_agents
from app.services.case_access import get_authorized_case
from app.services.correlation_service import compute_case_correlations
from app.services.extraction_service import run_case_extraction
from app.services.graph_service import build_investigation_graph
from app.services.inference_gateway import InferenceGateway
from app.services.rag_service import index_case_into_rag
from app.services.sis_service import build_new_sis_version


router = APIRouter(tags=["investigations"])


@router.get("/inference/providers")
def list_inference_providers(current_user: User = Depends(get_current_user)):
    """Report status of configured inference providers (no silent auto-switching)."""
    return {"providers": InferenceGateway().get_provider_statuses()}


@router.post("/cases/{case_id}/extract")
def trigger_extraction(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    job, reports = run_case_extraction(db, case=case, actor=current_user)
    db.commit()
    return {
        "job": JobRead.model_validate(job),
        "reports": [r.model_dump() for r in reports],
    }


@router.post("/cases/{case_id}/agents/run")
def trigger_agents(
    case_id: str,
    req: PipelineRunRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    job, executions = run_supervisor_and_agents(db, case=case, actor=current_user, provider=req.provider)
    db.commit()
    return {
        "job": JobRead.model_validate(job),
        "executions": [AgentExecutionRead.model_validate(e) for e in executions],
    }


@router.post("/cases/{case_id}/pipeline/run")
def run_full_investigation_pipeline(
    case_id: str,
    req: PipelineRunRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Execute extraction -> agents/supervisor -> correlation -> graph -> RAG -> SIS draft cleanly."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    ext_job, ext_reports = run_case_extraction(db, case=case, actor=current_user)

    agent_job = None
    executions: list[AgentExecution] = []
    if req.run_agents:
        agent_job, executions = run_supervisor_and_agents(db, case=case, actor=current_user, provider=req.provider)

    corr_version = None
    corr_links: list[CorrelationLink] = []
    if req.run_correlation:
        corr_version, corr_links = compute_case_correlations(db, case=case, actor=current_user)

    graph_summary = None
    if req.run_graph:
        g = build_investigation_graph(db, case=case)
        graph_summary = {
            "node_count": g["node_count"],
            "edge_count": g["edge_count"],
            "neo4j_status": g["neo4j_status"],
        }

    sis = None
    if req.update_sis:
        sis = build_new_sis_version(
            db,
            case=case,
            actor=current_user,
            change_summary="Full orchestrated H-MACFR pipeline run",
        )

    rag_summary = None
    if req.run_rag:
        rag_summary = index_case_into_rag(db, case=case)

    db.commit()
    return {
        "case_id": case.id,
        "extraction_job": JobRead.model_validate(ext_job),
        "extraction_reports_count": len(ext_reports),
        "agent_job": JobRead.model_validate(agent_job) if agent_job else None,
        "agent_executions": [AgentExecutionRead.model_validate(e) for e in executions],
        "correlation_version": corr_version,
        "correlation_count": len(corr_links),
        "graph_summary": graph_summary,
        "rag_summary": rag_summary,
        "sis_version_number": sis.version_number if sis else None,
        "sis_version_id": sis.id if sis else None,
    }


@router.get("/cases/{case_id}/jobs", response_model=list[JobRead])
def list_case_jobs(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(InvestigationJob)
        .where(InvestigationJob.case_id == case.id, InvestigationJob.organization_id == case.organization_id)
        .order_by(InvestigationJob.created_at.desc())
    ).scalars().all()
    return rows


@router.get("/cases/{case_id}/artifacts", response_model=list[NormalizedArtifactRead])
def list_case_artifacts(
    case_id: str,
    domain: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    stmt = select(NormalizedArtifactRecord).where(
        NormalizedArtifactRecord.case_id == case.id,
        NormalizedArtifactRecord.organization_id == case.organization_id,
    )
    if domain:
        stmt = stmt.where(NormalizedArtifactRecord.artifact_domain == domain)
    rows = db.execute(stmt.order_by(NormalizedArtifactRecord.event_timestamp.asc().nullslast())).scalars().all()
    return rows


@router.get("/cases/{case_id}/agents", response_model=list[AgentExecutionRead])
def list_agent_executions(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(AgentExecution)
        .where(AgentExecution.case_id == case.id, AgentExecution.organization_id == case.organization_id)
        .order_by(AgentExecution.version.desc(), AgentExecution.agent_name.asc())
    ).scalars().all()
    return rows


@router.get("/cases/{case_id}/correlations", response_model=list[CorrelationLinkRead])
def list_correlations(
    case_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    rows = db.execute(
        select(CorrelationLink)
        .where(CorrelationLink.case_id == case.id, CorrelationLink.organization_id == case.organization_id)
        .order_by(CorrelationLink.version.desc(), CorrelationLink.confidence.desc())
    ).scalars().all()
    return rows

