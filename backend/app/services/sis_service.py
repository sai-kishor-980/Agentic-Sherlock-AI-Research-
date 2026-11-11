import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.rbac import Role
from app.models.entities import (
    AgentExecution,
    Case,
    ChallengeStatus,
    CorrelationLink,
    EvidenceItem,
    ExecutionState,
    InvestigatorChallenge,
    NormalizedArtifactRecord,
    SISStatus,
    SISVersion,
    User,
)
from app.services.audit_service import record_audit_event
from app.services.rag_service import query_case_rag


def build_new_sis_version(
    db: Session,
    *,
    case: Case,
    actor: User,
    change_summary: str = "Automated reconstruction synthesis",
) -> SISVersion:
    """
    Synthesize an immutable versioned Shared Investigation State (SIS) snapshot from:
    - Registered & integrity-checked evidence
    - Extracted normalized artifacts with provenance
    - Latest agent execution statuses and outputs (never inventing failed AI inference)
    - Deterministic cross-artifact correlation links (separating causation from proximity)
    - XAI trace, unknowns, contradictions, limitations, and alternative explanations
    """
    next_ver = (
        db.execute(
            select(func.coalesce(func.max(SISVersion.version_number), 0)).where(SISVersion.case_id == case.id)
        ).scalar_one()
        + 1
    )

    evidence_items = list(
        db.execute(
            select(EvidenceItem)
            .where(EvidenceItem.case_id == case.id, EvidenceItem.organization_id == case.organization_id)
            .order_by(EvidenceItem.registered_at.asc())
        )
        .scalars()
        .all()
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
    latest_agent_ver = db.execute(
        select(func.coalesce(func.max(AgentExecution.version), 0)).where(AgentExecution.case_id == case.id)
    ).scalar_one()
    agent_runs = (
        list(
            db.execute(
                select(AgentExecution).where(
                    AgentExecution.case_id == case.id, AgentExecution.version == latest_agent_ver
                )
            )
            .scalars()
            .all()
        )
        if latest_agent_ver > 0
        else []
    )
    latest_corr_ver = db.execute(
        select(func.coalesce(func.max(CorrelationLink.version), 0)).where(CorrelationLink.case_id == case.id)
    ).scalar_one()
    corrs = (
        list(
            db.execute(
                select(CorrelationLink).where(
                    CorrelationLink.case_id == case.id, CorrelationLink.version == latest_corr_ver
                )
            )
            .scalars()
            .all()
        )
        if latest_corr_ver > 0
        else []
    )

    # Timeline constructed solely from timestamped artifacts
    timeline = [
        {
            "event_id": f"tl-{idx + 1}",
            "timestamp": a.event_timestamp.isoformat(),
            "domain": a.artifact_domain,
            "artifact_type": a.artifact_type,
            "summary": a.summary,
            "artifact_id": a.id,
            "evidence_id": a.evidence_id,
            "source_filename": a.source_filename,
            "source_locator": a.source_locator,
        }
        for idx, a in enumerate(artifacts)
        if a.event_timestamp is not None
    ]

    # Collect established factual findings + verified AI findings from completed agents
    findings: list[dict[str, Any]] = []
    entities: list[dict[str, Any]] = []
    unknowns: list[str] = []
    limitations: list[str] = []
    contradictions: list[dict[str, Any]] = []
    alternatives: list[str] = [
        "Observed network or host activity may originate from legitimate user or administrative automation unless corroborating execution/delivery artifacts establish malicious intent."
    ]
    xai_claims: list[dict[str, Any]] = []

    seen_entities: set[tuple[str, str]] = set()
    for ar in agent_runs:
        out = ar.structured_output or {}
        for f in out.get("deterministic_findings", []):
            findings.append(
                {
                    "finding_id": f.get("finding_id"),
                    "agent": ar.agent_name,
                    "classification": "ESTABLISHED_FACT",
                    "title": f.get("title"),
                    "statement": f.get("statement"),
                    "confidence": f.get("confidence", 1.0),
                    "supporting_artifact_ids": f.get("supporting_artifact_ids", []),
                    "supporting_evidence_ids": f.get("supporting_evidence_ids", []),
                    "timestamp": f.get("timestamp"),
                }
            )
            xai_claims.append(
                {
                    "claim_id": f.get("finding_id"),
                    "claim": f.get("statement"),
                    "source": f"deterministic_extraction:{ar.agent_name}",
                    "confidence": f.get("confidence", 1.0),
                    "supporting_evidence_ids": f.get("supporting_evidence_ids", []),
                    "supporting_artifact_ids": f.get("supporting_artifact_ids", []),
                    "alternative_explanation": "Artifact content reflects parsed structure at extraction time; spoofing or benign reuse remains possible unless independently corroborated.",
                }
            )
        ai_interp = out.get("ai_interpretation") or out.get("ai_synthesis")
        if ar.status == ExecutionState.COMPLETED and isinstance(ai_interp, dict):
            for idx, af in enumerate(ai_interp.get("findings", [])):
                cid = f"{ar.agent_name}-ai-{idx + 1}"
                findings.append(
                    {
                        "finding_id": cid,
                        "agent": ar.agent_name,
                        "classification": "AI_HYPOTHESIS",
                        "model": ar.model_name,
                        "adapter": ar.adapter_name,
                        "provider": ar.provider,
                        "title": af.get("title", "AI Hypothesis"),
                        "statement": af.get("statement", str(af)),
                        "confidence": af.get("confidence", 0.65),
                        "supporting_artifact_ids": af.get("supporting_artifact_ids", ar.input_references[:5]),
                        "supporting_evidence_ids": af.get("supporting_evidence_ids", ar.output_references),
                    }
                )
                xai_claims.append(
                    {
                        "claim_id": cid,
                        "claim": af.get("statement", str(af)),
                        "source": f"model:{ar.model_name}/adapter:{ar.adapter_name} ({ar.provider})",
                        "confidence": af.get("confidence", 0.65),
                        "supporting_evidence_ids": af.get("supporting_evidence_ids", ar.output_references),
                        "supporting_artifact_ids": af.get("supporting_artifact_ids", []),
                        "alternative_explanation": af.get("alternative_explanation"),
                    }
                )
        elif ar.status in (ExecutionState.FAILED, ExecutionState.BLOCKED):
            limitations.append(
                f"{ar.agent_name} model reasoning {ar.status.value}: {ar.failure_details or 'Provider unavailable'}; only deterministic extracted artifacts recorded."
            )
        elif ar.status == ExecutionState.NOT_IN_SCOPE:
            unknowns.append(f"No evidence submitted in scope for {ar.agent_name}; telemetry from that domain is absent.")

        for ent in out.get("extracted_entities", []):
            k = (ent.get("type", ""), ent.get("value", ""))
            if k not in seen_entities and k[1]:
                seen_entities.add(k)
                entities.append(ent)

        limitations.extend(ar.limitations or [])

    # Highlight strong cross-evidence correlations and email auth failures
    for c in corrs:
        cid = f"corr-{c.id[:8]}"
        xai_claims.append(
            {
                "claim_id": cid,
                "claim": c.rationale,
                "source": f"correlation_engine:{c.link_type}",
                "confidence": c.confidence,
                "causation_established": c.causation_established,
                "supporting_evidence_ids": c.supporting_evidence_ids,
                "supporting_artifact_ids": [c.source_artifact_id, c.target_artifact_id],
                "alternative_explanation": (
                    "Temporal proximity alone does not establish causality."
                    if c.link_type == "TEMPORAL_PROXIMITY"
                    else "Shared network/host identifier should be corroborated against full host execution state."
                ),
            }
        )

    # Check authentication contradictions / spoofing indicators in email artifacts
    for a in artifacts:
        if a.artifact_domain == "email":
            auth = (a.payload or {}).get("authentication_results") or ""
            auth_text = " ".join(str(x) for x in auth) if isinstance(auth, list) else str(auth)
            if "fail" in auth_text.lower():
                contradictions.append(
                    {
                        "type": "EMAIL_AUTHENTICATION_FAILURE",
                        "artifact_id": a.id,
                        "evidence_id": a.evidence_id,
                        "detail": f"Email authentication failure reported in Authentication-Results: {auth_text}",
                    }
                )
        limitations.extend(a.limitations or [])

    # Mark missing domain evidence explicitly as unknowns
    present_domains = {a.artifact_domain for a in artifacts}
    for required_domain in ("network", "memory", "disk", "logs", "registry", "email"):
        if required_domain not in present_domains:
            unknowns.append(f"No artifacts observed in '{required_domain}' domain.")

    # Mark open challenges from prior versions cleanly
    open_challenges = db.execute(
        select(InvestigatorChallenge).where(
            InvestigatorChallenge.case_id == case.id,
            InvestigatorChallenge.status == ChallengeStatus.OPEN,
        )
    ).scalars().all()

    state_payload: dict[str, Any] = {
        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "scenario_type": case.scenario_type.value,
        },
        "evidence_summary": [
            {
                "evidence_id": ev.id,
                "evidence_uid": ev.evidence_uid,
                "filename": ev.filename,
                "evidence_type": ev.detected_type,
                "sha256": ev.sha256,
                "integrity_verified": ev.integrity_verified,
                "examination_authorized": ev.examination_authorized,
                "remote_transfer_authorized": ev.remote_transfer_authorized,
            }
            for ev in evidence_items
        ],
        "agent_executions": [
            {
                "agent_name": ar.agent_name,
                "status": ar.status.value,
                "provider": ar.provider,
                "model_name": ar.model_name,
                "adapter_name": ar.adapter_name,
                "quantization": ar.quantization,
                "execution_id": ar.execution_id,
                "failure_details": ar.failure_details,
            }
            for ar in agent_runs
        ],
        "timeline": timeline,
        "entities": entities,
        "findings": findings[:200],
        "correlations": [
            {
                "id": c.id,
                "link_type": c.link_type,
                "causation_established": c.causation_established,
                "confidence": c.confidence,
                "rationale": c.rationale,
                "source_artifact_id": c.source_artifact_id,
                "target_artifact_id": c.target_artifact_id,
                "supporting_evidence_ids": c.supporting_evidence_ids,
            }
            for c in corrs
        ],
        "contradictions": contradictions,
        "unknowns": list(dict.fromkeys(unknowns)),
        "alternative_explanations": alternatives,
        "limitations": list(dict.fromkeys(limitations)),
        "open_challenges_count": len(open_challenges),
    }

    xai_trace: dict[str, Any] = {
        "schema": "H-MACFR-XAI-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "claims": xai_claims[:250],
        "model_execution_disclosure": [
            {
                "agent_name": ar.agent_name,
                "status": ar.status.value,
                "provider": ar.provider,
                "model_name": ar.model_name,
                "adapter_name": ar.adapter_name,
                "failure_details": ar.failure_details,
            }
            for ar in agent_runs
        ],
    }

    canonical_bytes = json.dumps({"state": state_payload, "xai": xai_trace}, sort_keys=True, default=str).encode("utf-8")
    snapshot_hash = hashlib.sha256(canonical_bytes).hexdigest()

    # Supersede older DRAFT / UNDER_REVIEW versions
    prior_drafts = db.execute(
        select(SISVersion).where(
            SISVersion.case_id == case.id,
            SISVersion.status.in_([SISStatus.DRAFT, SISStatus.UNDER_REVIEW]),
        )
    ).scalars().all()
    for pd in prior_drafts:
        pd.status = SISStatus.SUPERSEDED

    sis = SISVersion(
        id=str(uuid.uuid4()),
        organization_id=case.organization_id,
        case_id=case.id,
        version_number=next_ver,
        status=SISStatus.DRAFT,
        state_payload=state_payload,
        xai_trace=xai_trace,
        snapshot_hash=snapshot_hash,
        change_summary=change_summary,
        created_by_id=actor.id,
    )
    db.add(sis)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="sis.create_version",
        resource_type="sis_version",
        resource_id=sis.id,
        metadata={"version_number": next_ver, "snapshot_hash": snapshot_hash},
    )
    db.flush()
    return sis


def diff_sis_versions(a: SISVersion, b: SISVersion) -> dict[str, Any]:
    """Compare two SIS snapshots deterministically."""
    sa, sb = a.state_payload, b.state_payload
    return {
        "from_version": a.version_number,
        "to_version": b.version_number,
        "findings_delta": len(sb.get("findings", [])) - len(sa.get("findings", [])),
        "timeline_delta": len(sb.get("timeline", [])) - len(sa.get("timeline", [])),
        "correlations_delta": len(sb.get("correlations", [])) - len(sa.get("correlations", [])),
        "entities_delta": len(sb.get("entities", [])) - len(sa.get("entities", [])),
        "from_hash": a.snapshot_hash,
        "to_hash": b.snapshot_hash,
    }


def submit_sis_for_review(db: Session, *, sis: SISVersion, actor: User) -> SISVersion:
    sis.status = SISStatus.UNDER_REVIEW
    record_audit_event(
        db,
        organization_id=sis.organization_id,
        case_id=sis.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="sis.submit_review",
        resource_type="sis_version",
        resource_id=sis.id,
    )
    db.flush()
    return sis


def approve_sis_version(db: Session, *, sis: SISVersion, actor: User) -> SISVersion:
    if actor.role not in (Role.LEAD_INVESTIGATOR, Role.REVIEWER):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only lead_investigator or reviewer may approve an investigation reconstruction.",
        )
    open_cnt = db.execute(
        select(func.count(InvestigatorChallenge.id)).where(
            InvestigatorChallenge.case_id == sis.case_id,
            InvestigatorChallenge.status == ChallengeStatus.OPEN,
        )
    ).scalar_one()
    if open_cnt > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot approve SIS while {open_cnt} investigator challenge(s) remain OPEN.",
        )
    sis.status = SISStatus.APPROVED
    sis.approved_by_id = actor.id
    sis.approved_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        organization_id=sis.organization_id,
        case_id=sis.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="sis.approve",
        resource_type="sis_version",
        resource_id=sis.id,
        metadata={"version_number": sis.version_number, "snapshot_hash": sis.snapshot_hash},
    )
    db.flush()
    return sis


def create_challenge(
    db: Session,
    *,
    case: Case,
    sis: SISVersion,
    actor: User,
    target_claim_id: str,
    challenge_reason: str,
    alternative_hypothesis: str = "",
) -> InvestigatorChallenge:
    ch = InvestigatorChallenge(
        id=str(uuid.uuid4()),
        organization_id=case.organization_id,
        case_id=case.id,
        sis_version_id=sis.id,
        target_claim_id=target_claim_id,
        challenge_reason=challenge_reason,
        alternative_hypothesis=alternative_hypothesis,
        status=ChallengeStatus.OPEN,
        raised_by_id=actor.id,
    )
    db.add(ch)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="sis.challenge.create",
        resource_type="challenge",
        resource_id=ch.id,
        metadata={"target_claim_id": target_claim_id},
    )
    db.flush()
    return ch


def resolve_challenge(
    db: Session,
    *,
    challenge: InvestigatorChallenge,
    actor: User,
    new_status: ChallengeStatus,
    resolution_notes: str,
) -> InvestigatorChallenge:
    if actor.role not in (Role.LEAD_INVESTIGATOR, Role.REVIEWER, Role.INVESTIGATOR):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to resolve investigator challenge.",
        )
    challenge.status = new_status
    challenge.resolution_notes = resolution_notes
    challenge.resolved_by_id = actor.id
    challenge.resolved_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        organization_id=challenge.organization_id,
        case_id=challenge.case_id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="sis.challenge.resolve",
        resource_type="challenge",
        resource_id=challenge.id,
        metadata={"status": new_status.value},
    )
    db.flush()
    return challenge


def answer_investigator_question(db: Session, *, case: Case, question: str) -> dict[str, Any]:
    """
    Evidence-grounded Investigator Assistant Q&A backed strictly by case-scoped RAG
    plus the latest SIS snapshot. Never invents unverified evidence.
    """
    hits = query_case_rag(case=case, query_text=question, top_k=6)
    latest_sis = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id).order_by(SISVersion.version_number.desc())
    ).scalars().first()

    if not hits:
        return {
            "question": question,
            "grounded": False,
            "answer": (
                "No matching forensic chunks were found in this case's indexed vector store. "
                "Run extraction and RAG indexing first, or inspect missing-domain unknowns."
            ),
            "citations": [],
            "sis_version": latest_sis.version_number if latest_sis else None,
        }

    top = hits[:4]
    lines = [
        f"Grounded answer from {len(top)} case-scoped retrieval hit(s) (SIS v{latest_sis.version_number if latest_sis else 'N/A'}):"
    ]
    for idx, h in enumerate(top, start=1):
        lines.append(
            f"[{idx}] ({h.get('domain')}, locator={h.get('source_locator')}, evidence_id={h.get('evidence_id')}, score={h.get('score')}): {h.get('text', '')[:280]}"
        )
    return {
        "question": question,
        "grounded": True,
        "answer": "\n".join(lines),
        "citations": top,
        "sis_version": latest_sis.version_number if latest_sis else None,
    }
