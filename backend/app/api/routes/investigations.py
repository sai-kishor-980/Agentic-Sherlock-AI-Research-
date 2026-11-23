import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import PROJECT_ROOT, get_settings
from app.core.rbac import Role, require_roles
from app.db.session import get_db
from app.models.entities import (
    AgentExecution,
    CorrelationLink,
    InferenceProviderName,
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
    RemoteInferenceConfigRequest,
)
from app.services.agent_orchestrator import run_supervisor_and_agents
from app.services.audit_service import record_audit_event
from app.services.case_access import get_authorized_case
from app.services.correlation_service import compute_case_correlations
from app.services.extraction_service import run_case_extraction
from app.services.graph_service import build_investigation_graph
from app.services.inference_gateway import InferenceGateway
from app.services.rag_service import index_case_into_rag
from app.services.scenario_classifier import identify_case_scenario
from app.services.sis_service import build_new_sis_version
from app.services.xai_inspector import inspect_artifact_bytes


router = APIRouter(tags=["investigations"])

_NOTEBOOK_CATALOG = {
    "colab": {
        "id": "colab",
        "title": "Google Colab GPU Bridge (T4 / A100)",
        "filename": "Agentic_Sherlock_Inference_Bridge.ipynb",
        "path": PROJECT_ROOT / "inference" / "colab" / "Agentic_Sherlock_Inference_Bridge.ipynb",
        "tunnel": "Cloudflare Tunnel (trycloudflare.com) — zero ngrok signup needed",
        "description": "Unpacks sherlock_adapters.zip, loads Qwen/Qwen3-8B + Qwen2.5-7B-Instruct-bnb-4bit in 4-bit NF4, and exposes /health & /v1/generate.",
    },
    "kaggle": {
        "id": "kaggle",
        "title": "Kaggle Notebook GPU Bridge (P100 / T4 x2)",
        "filename": "Agentic_Sherlock_Kaggle_Bridge.ipynb",
        "path": PROJECT_ROOT / "inference" / "colab" / "Agentic_Sherlock_Kaggle_Bridge.ipynb",
        "tunnel": "Cloudflare Tunnel (trycloudflare.com) with /kaggle/input dataset discovery",
        "description": "Mounts sherlock-adapters from Kaggle Input Datasets or /kaggle/working and serves Qwen3-8B + Qwen2.5-7B multi-LoRA over HTTPS.",
    },
}


@router.get("/inference/providers")
def list_inference_providers(current_user: User = Depends(get_current_user)):
    """Report status of configured inference providers (no silent auto-switching)."""
    return {"providers": InferenceGateway().get_provider_statuses()}


@router.get("/inference/notebooks")
def list_inference_notebooks(current_user: User = Depends(get_current_user)):
    """List downloadable Colab & Kaggle remote GPU bridge notebooks."""
    items = []
    for nb in _NOTEBOOK_CATALOG.values():
        items.append(
            {
                "id": nb["id"],
                "title": nb["title"],
                "filename": nb["filename"],
                "tunnel": nb["tunnel"],
                "description": nb["description"],
                "available": Path(nb["path"]).exists(),
            }
        )
    return {"notebooks": items}


@router.get("/inference/notebooks/{target}")
def download_inference_notebook(target: str, current_user: User = Depends(get_current_user)):
    """Download the requested remote GPU inference bridge notebook (.ipynb)."""
    entry = _NOTEBOOK_CATALOG.get(target.lower().strip())
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notebook target not found.")
    nb_path = Path(entry["path"])
    if not nb_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Notebook missing at {nb_path.name}")
    return FileResponse(
        path=str(nb_path),
        media_type="application/x-ipynb+json",
        filename=entry["filename"],
    )


@router.post("/inference/remote-config")
def configure_remote_inference_endpoint(
    payload: RemoteInferenceConfigRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Save and immediately test a live Remote Colab/Kaggle or Prod GPU endpoint URL without restarting backend."""
    require_roles(
        current_user.role,
        {Role.ORG_ADMIN, Role.LEAD_INVESTIGATOR, Role.INVESTIGATOR, Role.PLATFORM_ADMIN},
        "configure remote GPU endpoint",
    )
    cleaned_url = payload.base_url.strip().rstrip("/")
    parsed = urlparse(cleaned_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"https", "http"} or not host:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Provide a valid http(s) endpoint URL.")
    is_local_or_lan = (
        host in {"127.0.0.1", "localhost", "0.0.0.0"}
        or host.startswith("192.168.")
        or host.startswith("10.")
        or host.startswith("172.")
        or host.endswith(".local")
    )
    if parsed.scheme == "http" and not is_local_or_lan:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Remote GPU bridge URLs must use HTTPS (e.g. https://...trycloudflare.com).",
        )

    settings = get_settings()
    if payload.provider == InferenceProviderName.COLAB_GPU:
        settings.inference_colab_url = cleaned_url
        settings.inference_colab_api_key = payload.api_key.strip()
        os.environ["INFERENCE_COLAB_URL"] = cleaned_url
        os.environ["INFERENCE_COLAB_API_KEY"] = payload.api_key.strip()
    elif payload.provider == InferenceProviderName.PROD_GPU:
        settings.inference_prod_gpu_url = cleaned_url
        os.environ["INFERENCE_PROD_GPU_URL"] = cleaned_url
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Remote endpoint configuration applies to colab_gpu or prod_gpu.",
        )

    statuses = InferenceGateway().get_provider_statuses()
    matched = next((p for p in statuses if p.get("provider") == payload.provider.value), None)
    reachable = bool(matched and matched.get("available"))

    record_audit_event(
        db,
        organization_id=current_user.organization_id,
        actor_id=current_user.id,
        actor_role=current_user.role.value,
        action="inference.remote_configured",
        resource_type="inference_provider",
        resource_id=payload.provider.value,
        outcome="SUCCESS" if reachable else "UNREACHABLE",
        metadata={
            "provider": payload.provider.value,
            "endpoint": cleaned_url,
            "reachable": reachable,
            "has_api_key": bool(payload.api_key.strip()),
        },
    )
    db.commit()
    return {
        "configured_provider": payload.provider.value,
        "endpoint": cleaned_url,
        "reachable": reachable,
        "details": matched.get("details") if matched else "Saved endpoint URL.",
        "provider_status": matched,
        "providers": statuses,
    }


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
    job, executions = run_supervisor_and_agents(
        db,
        case=case,
        actor=current_user,
        provider=req.provider,
        exhaustive_batches=req.exhaustive_batches,
    )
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
    """Execute extraction -> agents/supervisor -> correlation -> scenario identification -> graph -> RAG -> SIS draft cleanly."""
    case = get_authorized_case(db, case_id=case_id, user=current_user, require_write=True)
    if req.require_vault_lock and not case.vault_locked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Evidence vault must be locked before running the full investigation.",
        )
    ext_job, ext_reports = run_case_extraction(db, case=case, actor=current_user)

    agent_job = None
    executions: list[AgentExecution] = []
    if req.run_agents:
        agent_job, executions = run_supervisor_and_agents(
            db,
            case=case,
            actor=current_user,
            provider=req.provider,
            exhaustive_batches=req.exhaustive_batches,
        )

    corr_version = None
    corr_links: list[CorrelationLink] = []
    if req.run_correlation:
        corr_version, corr_links = compute_case_correlations(db, case=case, actor=current_user)

    scenario_identification = identify_case_scenario(db, case=case)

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
        "scenario_type": case.scenario_type.value,
        "scenario_identification": scenario_identification,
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


@router.get("/cases/{case_id}/artifacts/{artifact_id}/inspect-bytes")
def inspect_case_artifact_bytes(
    case_id: str,
    artifact_id: str,
    offset: Optional[int] = Query(default=None, ge=0),
    length: int = Query(default=256, ge=1, le=1024),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Bounded, audited working-copy byte/hex inspection for a normalized artifact."""
    case = get_authorized_case(db, case_id=case_id, user=current_user)
    artifact = db.get(NormalizedArtifactRecord, artifact_id)
    if artifact is None or artifact.case_id != case.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Normalized artifact not found.")
    res = inspect_artifact_bytes(
        db,
        artifact=artifact,
        actor=current_user,
        offset=offset,
        length=length,
    )
    db.commit()
    return res

