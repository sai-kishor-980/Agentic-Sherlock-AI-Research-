import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    AgentExecution,
    Case,
    EvidenceItem,
    ExecutionState,
    InferenceProviderName,
    InvestigationJob,
    NormalizedArtifactRecord,
    User,
)
from app.services.audit_service import record_audit_event
from app.services.event_bus import event_bus
from app.services.inference_gateway import InferenceGateway

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from workers.app.agents import AgentSpec  # noqa: E402
from workers.app.supervisor import run_parallel_domain_agents  # noqa: E402


_STR_TO_STATE = {
    "COMPLETED": ExecutionState.COMPLETED,
    "INSUFFICIENT_EVIDENCE": ExecutionState.INSUFFICIENT_EVIDENCE,
    "NOT_IN_SCOPE": ExecutionState.NOT_IN_SCOPE,
    "FAILED": ExecutionState.FAILED,
    "BLOCKED": ExecutionState.BLOCKED,
}


def compute_case_evidence_version_hash(db: Session, *, case_id: str) -> str:
    """Compute a deterministic fingerprint of authorized case evidence & extracted artifacts for Pre-SIS staleness checks."""
    ev_rows = db.execute(
        select(
            EvidenceItem.id,
            EvidenceItem.sha256,
            EvidenceItem.examination_authorized,
            EvidenceItem.remote_transfer_authorized,
        )
        .where(EvidenceItem.case_id == case_id)
        .order_by(EvidenceItem.id.asc())
    ).all()
    art_ids = db.execute(
        select(NormalizedArtifactRecord.id)
        .where(NormalizedArtifactRecord.case_id == case_id)
        .order_by(NormalizedArtifactRecord.id.asc())
    ).scalars().all()
    snapshot = {
        "evidence": [
            {
                "id": str(r[0]),
                "sha256": str(r[1]),
                "exam": bool(r[2]),
                "remote": bool(r[3]),
            }
            for r in ev_rows
        ],
        "artifact_ids": [str(a) for a in art_ids],
    }
    raw = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def mark_prior_executions_stale(db: Session, *, case_id: str) -> int:
    """Mark all prior non-STALE agent executions STALE when new evidence is registered or re-authorized."""
    rows = list(
        db.execute(
            select(AgentExecution).where(
                AgentExecution.case_id == case_id,
                AgentExecution.status != ExecutionState.STALE,
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        row.status = ExecutionState.STALE
    db.flush()
    return len(rows)


def run_supervisor_and_agents(
    db: Session,
    *,
    case: Case,
    actor: User,
    provider: Optional[InferenceProviderName | str] = None,
    exhaustive_batches: bool = False,
) -> tuple[InvestigationJob, list[AgentExecution]]:
    """Execute Supervisor coordination + all 5 independent H-MACFR domain agents concurrently."""
    mark_prior_executions_stale(db, case_id=case.id)

    settings = get_settings()
    gateway = InferenceGateway()
    resolved_provider = gateway._resolve_provider_name(provider)
    investigation_run_id = str(uuid.uuid4())
    evidence_version_hash = compute_case_evidence_version_hash(db, case_id=case.id)

    next_version = (
        db.execute(
            select(func.coalesce(func.max(InvestigationJob.version), 0)).where(
                InvestigationJob.case_id == case.id,
                InvestigationJob.job_type == "AGENTS_AND_SUPERVISOR",
            )
        ).scalar_one()
        + 1
    )

    started_at = datetime.now(timezone.utc)
    job = InvestigationJob(
        id=str(uuid.uuid4()),
        organization_id=case.organization_id,
        case_id=case.id,
        job_type="AGENTS_AND_SUPERVISOR",
        status=ExecutionState.RUNNING,
        version=next_version,
        provider=resolved_provider,
        summary_message=f"Executing 5 forensic agents + Supervisor via provider '{resolved_provider}'.",
        created_by_id=actor.id,
        started_at=started_at,
    )
    db.add(job)
    db.flush()
    event_bus.publish(case.id, "agents.started", {"job_id": job.id, "provider": resolved_provider, "version": next_version})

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
    ev_remote_flags = {ev.id: bool(ev.remote_transfer_authorized) for ev in evidence_items}

    artifact_dicts = [
        {
            "id": a.id,
            "evidence_id": a.evidence_id,
            "artifact_domain": a.artifact_domain,
            "artifact_type": a.artifact_type,
            "source_filename": a.source_filename,
            "source_locator": a.source_locator,
            "event_timestamp": a.event_timestamp.isoformat() if a.event_timestamp else None,
            "summary": a.summary,
            "payload": a.payload,
        }
        for a in artifacts
    ]

    def _infer_bridge(
        spec: AgentSpec,
        prompt: str,
        prov: str,
        ev_ids: list[str],
        remote_ok: bool,
    ) -> dict[str, Any]:
        exec_id = str(uuid.uuid4())
        res = gateway.invoke(
            provider_name=prov,
            agent_name=spec.agent_name,
            adapter_name=spec.adapter_name,
            system_prompt=spec.system_prompt,
            user_prompt=prompt,
            evidence_ids=ev_ids,
            remote_transfer_authorized=remote_ok,
            execution_id=exec_id,
        )
        return res.model_dump()

    domain_results = run_parallel_domain_agents(
        case_id=case.id,
        scenario_type=case.scenario_type.value,
        provider=resolved_provider,
        artifacts=artifact_dicts,
        evidence_remote_flags=ev_remote_flags,
        infer_fn=_infer_bridge,
        batch_size=settings.agent_batch_size,
        max_batches=settings.agent_max_batches,
        exhaustive_batches=exhaustive_batches,
        investigation_run_id=investigation_run_id,
    )

    persisted: list[AgentExecution] = []
    for agent_name, res in domain_results.items():
        state = _STR_TO_STATE.get(res["status"], ExecutionState.FAILED)
        rec = AgentExecution(
            id=str(uuid.uuid4()),
            organization_id=case.organization_id,
            case_id=case.id,
            job_id=job.id,
            agent_name=agent_name,
            version=next_version,
            status=state,
            provider=res.get("provider"),
            model_name=res.get("model_name"),
            adapter_name=res.get("adapter_name"),
            runtime_version=res.get("runtime_version"),
            quantization=res.get("quantization"),
            execution_id=res.get("execution_id") or str(uuid.uuid4()),
            investigation_run_id=res.get("investigation_run_id") or investigation_run_id,
            evidence_version_hash=evidence_version_hash,
            batch_manifest=res.get("batch_manifest") or {},
            input_references=res.get("input_references", []),
            output_references=res.get("output_references", []),
            structured_output=res.get("structured_output", {}),
            limitations=res.get("limitations", []),
            failure_details=res.get("failure_details"),
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
        )
        db.add(rec)
        persisted.append(rec)

    # Supervisor Coordination Execution (transparently uses deterministic orchestration + base_cybersecurity adapter candidate)
    in_scope_names = [a for a, r in domain_results.items() if r["status"] != "NOT_IN_SCOPE"]
    sup_exec_id = str(uuid.uuid4())
    sup_limitations = [
        "No dedicated supervisor PEFT adapter exists in sherlock_adapters.zip; Supervisor uses deterministic H-MACFR orchestration plus base_cybersecurity (Qwen/Qwen3-8B) when GPU provider is available."
    ]
    if not artifacts:
        sup_status = ExecutionState.INSUFFICIENT_EVIDENCE
        sup_out: dict[str, Any] = {"model_reasoning_status": "NOT_APPLICABLE", "coordinated_agents": []}
        sup_fail = None
        sup_model = None
        sup_rt = None
        sup_quant = None
    else:
        sup_prompt = (
            f"Case ID: {case.id}\nScenario: {case.scenario_type.value}\n"
            f"Domain Agent Results:\n"
            + json.dumps(
                {
                    name: {
                        "status": r["status"],
                        "deterministic_findings_count": len(r["structured_output"].get("deterministic_findings", [])),
                        "ai_interpretation": r["structured_output"].get("ai_interpretation"),
                    }
                    for name, r in domain_results.items()
                },
                default=str,
            )
        )
        all_ev_ids = sorted({ev.id for ev in evidence_items})
        all_remote_ok = all(ev_remote_flags.get(eid, False) for eid in all_ev_ids) if all_ev_ids else True
        sup_inf = gateway.invoke(
            provider_name=resolved_provider,
            agent_name="supervisor_agent",
            adapter_name="base_cybersecurity",
            system_prompt=(
                "You are the H-MACFR Supervisor Agent in Agentic Sherlock AI. Synthesize multi-agent observations into "
                "candidate hypotheses, contradictions, unknowns, and alternative explanations. Never fabricate evidence."
            ),
            user_prompt=sup_prompt,
            evidence_ids=all_ev_ids,
            remote_transfer_authorized=all_remote_ok,
            execution_id=sup_exec_id,
        )
        sup_status = _STR_TO_STATE.get(sup_inf.status, ExecutionState.FAILED)
        sup_out = {
            "model_reasoning_status": sup_inf.status,
            "coordinated_agents": list(FIVE_AGENT_NAMES),
            "in_scope_agents": in_scope_names,
            "not_in_scope_agents": [a for a in domain_results if a not in in_scope_names],
            "ai_synthesis": sup_inf.structured_json,
        }
        sup_fail = sup_inf.failure_details
        sup_model = sup_inf.model_name
        sup_rt = sup_inf.runtime_version
        sup_quant = sup_inf.quantization

    sup_record = AgentExecution(
        id=str(uuid.uuid4()),
        organization_id=case.organization_id,
        case_id=case.id,
        job_id=job.id,
        agent_name="supervisor_agent",
        version=next_version,
        status=sup_status,
        provider=resolved_provider,
        model_name=sup_model,
        adapter_name="base_cybersecurity",
        runtime_version=sup_rt,
        quantization=sup_quant,
        execution_id=sup_exec_id,
        investigation_run_id=investigation_run_id,
        evidence_version_hash=evidence_version_hash,
        batch_manifest={
            "parent_run_id": investigation_run_id,
            "coordinated_agents": list(FIVE_AGENT_NAMES),
            "in_scope_agents": in_scope_names,
            "not_in_scope_agents": [a for a in domain_results if a not in in_scope_names],
        },
        input_references=[a.id for a in artifacts],
        output_references=sorted({ev.id for ev in evidence_items}),
        structured_output=sup_out,
        limitations=sup_limitations,
        failure_details=sup_fail,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(sup_record)
    persisted.append(sup_record)

    states = {r.status for r in persisted}
    if states <= {ExecutionState.NOT_IN_SCOPE, ExecutionState.INSUFFICIENT_EVIDENCE}:
        job.status = ExecutionState.INSUFFICIENT_EVIDENCE
    elif ExecutionState.COMPLETED in states:
        job.status = ExecutionState.COMPLETED
    elif ExecutionState.BLOCKED in states:
        job.status = ExecutionState.BLOCKED
    else:
        job.status = ExecutionState.FAILED

    job.summary_message = (
        f"Supervisor+5-Agent run finished ({job.status.value}); "
        f"in_scope={len(in_scope_names)}, completed={sum(1 for r in persisted if r.status == ExecutionState.COMPLETED)}."
    )
    job.result_metadata = {
        "version": next_version,
        "provider": resolved_provider,
        "agent_statuses": {r.agent_name: r.status.value for r in persisted},
    }
    job.completed_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="investigation.run_agents",
        resource_type="job",
        resource_id=job.id,
        outcome=job.status.value,
        metadata={"provider": resolved_provider, "statuses": job.result_metadata["agent_statuses"]},
    )
    db.flush()
    event_bus.publish(case.id, "agents.completed", {"job_id": job.id, "status": job.status.value})
    return job, persisted


FIVE_AGENT_NAMES = ("network_agent", "memory_agent", "disk_agent", "logs_agent", "registry_agent")

