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
from app.services.agent_orchestrator import compute_case_evidence_version_hash
from app.services.audit_service import record_audit_event, require_intact_audit_chain, verify_audit_chain
from app.services.rag_service import query_case_rag


def validate_pre_sis_barrier(
    db: Session,
    *,
    case: Case,
    agent_runs: list[AgentExecution],
    current_evidence_version_hash: Optional[str] = None,
) -> dict[str, Any]:
    """Enforce Pre-SIS execution barrier consistency while honoring valid NOT_IN_SCOPE domains."""
    if current_evidence_version_hash is None:
        current_evidence_version_hash = compute_case_evidence_version_hash(db, case_id=case.id)
    run_ids = {r.investigation_run_id for r in agent_runs if r.investigation_run_id}
    if len(run_ids) > 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "EXECUTION_ID_CONFLICT",
                "message": "Conflicting parent investigation_run_id values found in latest execution batch.",
                "investigation_run_ids": sorted(run_ids),
            },
        )

    exec_ids = [r.execution_id for r in agent_runs if r.execution_id]
    if len(exec_ids) != len(set(exec_ids)):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "EXECUTION_ID_CONFLICT",
                "message": "Duplicate execution_id detected across distinct agent executions in the same run.",
            },
        )

    stale_agents = [r.agent_name for r in agent_runs if r.status == ExecutionState.STALE]
    if stale_agents:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "STALE_EVIDENCE",
                "message": (
                    f"Pre-SIS execution barrier blocked synthesis because agent runs ({', '.join(stale_agents)}) "
                    "are marked STALE after evidence or authorization changes. Re-run investigation agents first."
                ),
                "stale_agents": stale_agents,
            },
        )

    mismatched_hashes = [
        r.agent_name
        for r in agent_runs
        if r.evidence_version_hash and r.evidence_version_hash != current_evidence_version_hash
    ]
    if mismatched_hashes:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "STALE_EVIDENCE",
                "message": (
                    "Case evidence/authorization fingerprint changed after agent execution "
                    f"({', '.join(mismatched_hashes)}). Re-run agents before synthesizing SIS."
                ),
                "mismatched_agents": mismatched_hashes,
            },
        )

    agg = {
        "total_artifacts": 0,
        "analyzed_count": 0,
        "model_assessed_count": 0,
        "unassessed_by_model_count": 0,
        "skipped_count": 0,
        "failed_batch_count": 0,
        "unknown_id_count": 0,
        "duplicate_id_count": 0,
        "skipped_artifact_ids": [],
    }
    warnings: list[str] = []
    partial_batches_detected = False
    offline_agents: list[str] = []

    for r in agent_runs:
        if r.status == ExecutionState.NOT_IN_SCOPE:
            continue
        manifest = r.batch_manifest or {}
        acct = manifest.get("observation_accounting") or {}
        if acct:
            agg["total_artifacts"] += int(acct.get("total_artifacts", 0) or 0)
            agg["analyzed_count"] += int(acct.get("analyzed_count", 0) or 0)
            agg["model_assessed_count"] += int(acct.get("model_assessed_count", 0) or 0)
            agg["unassessed_by_model_count"] += int(acct.get("unassessed_by_model_count", 0) or 0)
            agg["skipped_count"] += int(acct.get("skipped_count", 0) or 0)
            agg["failed_batch_count"] += int(acct.get("failed_batch_count", 0) or 0)
            agg["unknown_id_count"] += int(acct.get("unknown_id_count", 0) or 0)
            agg["duplicate_id_count"] += int(acct.get("duplicate_id_count", 0) or 0)
            agg["skipped_artifact_ids"].extend(acct.get("skipped_artifact_ids") or [])

            batches_exec = int(manifest.get("batches_executed", 0) or 0)
            failed_cnt = int(acct.get("failed_batch_count", 0) or 0)
            if int(acct.get("skipped_count", 0) or 0) > 0:
                partial_batches_detected = True
                warnings.append(
                    f"{r.agent_name} skipped {acct.get('skipped_count')} artifact(s) due to bounded batch budget."
                )
            elif 0 < failed_cnt < batches_exec:
                partial_batches_detected = True
                warnings.append(
                    f"{r.agent_name} experienced {failed_cnt}/{batches_exec} partial batch failure(s)."
                )

        if r.status in (ExecutionState.FAILED, ExecutionState.BLOCKED):
            offline_agents.append(r.agent_name)

    if partial_batches_detected:
        barrier_status = "BARRIER_INCOMPLETE"
    elif offline_agents:
        barrier_status = "DETERMINISTIC_COMPLETE_MODEL_OFFLINE"
    elif not agent_runs:
        barrier_status = "NO_AGENT_EXECUTIONS"
    else:
        barrier_status = "COMPLETE"

    return {
        "investigation_run_id": next(iter(run_ids), None),
        "evidence_version_hash": current_evidence_version_hash,
        "barrier_status": barrier_status,
        "barrier_warnings": warnings,
        "offline_agents": offline_agents,
        "observation_accounting_summary": agg,
    }


def evaluate_finding_reference_and_claim_governance(
    db: Session,
    *,
    case: Case,
    findings: list[dict[str, Any]],
    claims: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Evaluate runtime finding-reference validity (Gamma_ref >= 0.95) and unsupported-claim
    rate (Gamma_unsup <= 0.05) with strict cross-case and cross-tenant reference isolation.
    """
    # 1. Fetch all valid artifact and evidence IDs belonging strictly to this case & organization
    valid_artifact_ids = set(
        db.execute(
            select(NormalizedArtifactRecord.id).where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )
    valid_evidence_ids = set(
        db.execute(
            select(EvidenceItem.id).where(
                EvidenceItem.case_id == case.id,
                EvidenceItem.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )

    all_known_artifact_ids = set(db.execute(select(NormalizedArtifactRecord.id)).scalars().all())
    all_known_evidence_ids = set(db.execute(select(EvidenceItem.id)).scalars().all())

    # 2. Evaluate Finding Reference Validity (Gamma_ref)
    total_findings = len(findings)
    valid_findings_count = 0
    invalid_findings: list[dict[str, Any]] = []
    cross_case_violations: list[str] = []

    for f in findings:
        fid = str(f.get("finding_id", "unknown"))
        supp_arts = f.get("supporting_artifact_ids") or []
        supp_evs = f.get("supporting_evidence_ids") or []
        has_locator = bool(f.get("source_locator"))

        if not supp_arts and not supp_evs:
            invalid_findings.append({"finding_id": fid, "reason": "NO_REFERENCES"})
            continue

        art_valid = True
        for aid in supp_arts:
            aid_str = str(aid)
            if aid_str not in valid_artifact_ids:
                art_valid = False
                if aid_str in all_known_artifact_ids:
                    cross_case_violations.append(f"Finding {fid} references cross-case/cross-tenant artifact {aid_str}")
                else:
                    invalid_findings.append({"finding_id": fid, "reason": f"NONEXISTENT_ARTIFACT_{aid_str}"})

        ev_valid = True
        for eid in supp_evs:
            eid_str = str(eid)
            if eid_str not in valid_evidence_ids:
                ev_valid = False
                if eid_str in all_known_evidence_ids:
                    cross_case_violations.append(f"Finding {fid} references cross-case/cross-tenant evidence {eid_str}")
                else:
                    invalid_findings.append({"finding_id": fid, "reason": f"NONEXISTENT_EVIDENCE_{eid_str}"})

        if art_valid and ev_valid and has_locator:
            valid_findings_count += 1
        elif not art_valid or not ev_valid:
            if not any(entry.get("finding_id") == fid for entry in invalid_findings):
                invalid_findings.append({"finding_id": fid, "reason": "INVALID_REFERENCE"})
        elif not has_locator:
            invalid_findings.append({"finding_id": fid, "reason": "MISSING_SOURCE_LOCATOR"})

    if total_findings == 0:
        gamma_ref = 0.0
        ref_status = "NO_EVALUATION_INPUTS"
    else:
        gamma_ref = round(valid_findings_count / total_findings, 4)
        ref_status = "PASSED" if gamma_ref >= 0.95 and not cross_case_violations else "FAILED"

    # 3. Evaluate Unsupported Claims (Gamma_unsup)
    total_claims = len(claims)
    unsupported_claims_count = 0
    unsupported_claims_list: list[dict[str, Any]] = []

    for c in claims:
        cid = str(c.get("claim_id", "unknown"))
        c_arts = c.get("supporting_artifact_ids") or []
        c_evs = c.get("supporting_evidence_ids") or []

        if not c_evs and not c_arts:
            unsupported_claims_count += 1
            unsupported_claims_list.append({"claim_id": cid, "reason": "NO_EVIDENCE_REFERENCES"})
            continue

        valid_claim_refs = all(str(aid) in valid_artifact_ids for aid in c_arts) and all(str(eid) in valid_evidence_ids for eid in c_evs)
        if not valid_claim_refs:
            unsupported_claims_count += 1
            unsupported_claims_list.append({"claim_id": cid, "reason": "INVALID_OR_CROSS_CASE_REFERENCES"})

    if total_claims == 0:
        gamma_unsup = 1.0
        unsup_status = "NO_EVALUATION_INPUTS"
    else:
        gamma_unsup = round(unsupported_claims_count / total_claims, 4)
        unsup_status = "PASSED" if gamma_unsup <= 0.05 and not cross_case_violations else "FAILED"

    passed_all = (
        total_findings > 0
        and total_claims > 0
        and gamma_ref >= 0.95
        and gamma_unsup <= 0.05
        and not cross_case_violations
    )

    return {
        "gamma_ref": gamma_ref,
        "gamma_unsup": gamma_unsup,
        "gamma_ref_threshold": 0.95,
        "gamma_unsup_threshold": 0.05,
        "total_findings": total_findings,
        "valid_findings": valid_findings_count,
        "invalid_findings": invalid_findings,
        "total_claims": total_claims,
        "unsupported_claims_count": unsupported_claims_count,
        "unsupported_claims": unsupported_claims_list,
        "cross_case_violations": cross_case_violations,
        "reference_governance_status": ref_status,
        "unsupported_claim_governance_status": unsup_status,
        "governance_gates_passed": bool(passed_all),
    }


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

    current_ev_hash = compute_case_evidence_version_hash(db, case_id=case.id)
    barrier_info = validate_pre_sis_barrier(
        db,
        case=case,
        agent_runs=agent_runs,
        current_evidence_version_hash=current_ev_hash,
    )

    # Split timeline: verified anchored UTC vs ambiguous / unresolved timestamps (never fabricate UTC)
    timeline: list[dict[str, Any]] = []
    unresolved_timeline_events: list[dict[str, Any]] = []
    tz_conf_counts: dict[str, int] = {}
    timestomp_suspects = 0

    for idx, a in enumerate(artifacts):
        tprov = (a.payload or {}).get("_time_provenance") or {}
        tz_conf = str(tprov.get("timezone_confidence") or ("EXACT_UTC" if a.event_timestamp is not None else "UNSPECIFIED"))
        tz_conf_counts[tz_conf] = tz_conf_counts.get(tz_conf, 0) + 1
        if tprov.get("is_timestomp_suspect"):
            timestomp_suspects += 1

        if a.event_timestamp is not None:
            timeline.append(
                {
                    "event_id": f"tl-{idx + 1}",
                    "timestamp": a.event_timestamp.isoformat(),
                    "raw_timestamp": tprov.get("raw_timestamp") or a.event_timestamp.isoformat(),
                    "timezone_confidence": tz_conf,
                    "precision": tprov.get("precision", "UNKNOWN"),
                    "filesystem_semantics": tprov.get("filesystem_semantics", "GENERIC_RECORD_TIMESTAMP"),
                    "is_timestomp_suspect": bool(tprov.get("is_timestomp_suspect", False)),
                    "domain": a.artifact_domain,
                    "artifact_type": a.artifact_type,
                    "summary": a.summary,
                    "artifact_id": a.id,
                    "evidence_id": a.evidence_id,
                    "source_filename": a.source_filename,
                    "source_locator": a.source_locator,
                }
            )
        else:
            unresolved_timeline_events.append(
                {
                    "event_id": f"tl-unres-{idx + 1}",
                    "raw_timestamp": tprov.get("raw_timestamp"),
                    "timezone_confidence": tz_conf,
                    "source_timezone": tprov.get("source_timezone"),
                    "precision": tprov.get("precision", "UNKNOWN"),
                    "filesystem_semantics": tprov.get("filesystem_semantics", "GENERIC_RECORD_TIMESTAMP"),
                    "clock_drift_seconds": tprov.get("clock_drift_seconds"),
                    "ambiguity_reason": tprov.get("ambiguity_reason") or "Timestamp lacks verified UTC designation.",
                    "is_timestomp_suspect": bool(tprov.get("is_timestomp_suspect", False)),
                    "domain": a.artifact_domain,
                    "artifact_type": a.artifact_type,
                    "summary": a.summary,
                    "artifact_id": a.id,
                    "evidence_id": a.evidence_id,
                    "source_filename": a.source_filename,
                    "source_locator": a.source_locator,
                }
            )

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
                    "source_locator": f.get("source_locator"),
                    "source_filename": f.get("source_filename"),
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
                    "source_locator": f.get("source_locator"),
                    "source_filename": f.get("source_filename"),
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

    # Mark missing domain evidence explicitly as unknowns and structured gaps
    present_domains = {a.artifact_domain for a in artifacts}
    evidence_gaps: list[dict[str, Any]] = []
    for required_domain in ("network", "memory", "disk", "logs", "registry", "email"):
        if required_domain not in present_domains:
            unknowns.append(f"No artifacts observed in '{required_domain}' domain.")
            remediation = {
                "memory": "Capture volatile RAM image (e.g. WinPmem or LiME) prior to host reboot.",
                "network": "Acquire perimeter PCAP or NetFlow telemetry covering incident timeframe.",
                "disk": "Acquire forensic disk image (E01/raw) or triage package containing MFT, USN, and Prefetch.",
                "logs": "Collect Windows Security, System, and Sysmon EVTX event logs.",
                "registry": "Acquire SYSTEM, SOFTWARE, SAM, and active user NTUSER.DAT hives.",
                "email": "Acquire RFC 822 / MIME .eml message headers and envelope telemetry.",
            }.get(required_domain, f"Acquire relevant telemetry in {required_domain} domain.")
            evidence_gaps.append(
                {
                    "gap_id": f"GAP-{required_domain.upper()}",
                    "domain": required_domain,
                    "gap_type": f"MISSING_{required_domain.upper()}_TELEMETRY",
                    "impact": f"Absence of {required_domain} evidence prevents host/network cross-verification in this domain.",
                    "remediation_guidance": remediation,
                }
            )

    # Mark open challenges from prior versions cleanly
    open_challenges = db.execute(
        select(InvestigatorChallenge).where(
            InvestigatorChallenge.case_id == case.id,
            InvestigatorChallenge.status == ChallengeStatus.OPEN,
        )
    ).scalars().all()

    if unresolved_timeline_events:
        unknowns.append(
            f"{len(unresolved_timeline_events)} artifact event(s) carry UNSPECIFIED/DST_AMBIGUOUS/uncalibrated timestamps and are segregated into unresolved_timeline_events rather than converted silently into UTC."
        )
    limitations.extend(barrier_info.get("barrier_warnings") or [])

    audit_check = verify_audit_chain(db, organization_id=case.organization_id, check_ledger_file=True)

    governance_metrics = evaluate_finding_reference_and_claim_governance(
        db,
        case=case,
        findings=findings,
        claims=xai_claims,
    )

    state_payload: dict[str, Any] = {
        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "scenario_type": case.scenario_type.value,
        },
        "investigation_run_id": barrier_info["investigation_run_id"],
        "evidence_version_hash": barrier_info["evidence_version_hash"],
        "barrier_status": barrier_info["barrier_status"],
        "barrier_warnings": barrier_info["barrier_warnings"],
        "governance_metrics": governance_metrics,
        "observation_accounting_summary": barrier_info["observation_accounting_summary"],
        "timestamp_provenance_summary": {
            "anchored_utc_count": len(timeline),
            "unresolved_ambiguous_count": len(unresolved_timeline_events),
            "by_timezone_confidence": tz_conf_counts,
            "timestomp_suspect_count": timestomp_suspects,
        },
        "audit_integrity_at_build": {
            "status": audit_check["status"],
            "db_row_count": audit_check["db_row_count"],
            "verified_at": audit_check["verified_at"],
        },
        "evidence_summary": [
            {
                "evidence_id": ev.id,
                "evidence_uid": ev.evidence_uid,
                "filename": ev.filename,
                "evidence_type": ev.detected_type,
                "sha256": ev.sha256,
                "additional_hashes": ev.additional_hashes,
                "is_encrypted_at_rest": ev.is_encrypted_at_rest,
                "vault_key_id": ev.vault_key_id,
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
                "investigation_run_id": ar.investigation_run_id,
                "observation_accounting": (ar.batch_manifest or {}).get("observation_accounting"),
                "failure_details": ar.failure_details,
            }
            for ar in agent_runs
        ],
        "timeline": timeline,
        "unresolved_timeline_events": unresolved_timeline_events,
        "entities": entities,
        "findings": findings[:200],
        "correlations": [
            {
                "id": c.id,
                "link_type": c.link_type,
                "epistemic_label": c.epistemic_label,
                "causation_established": c.causation_established,
                "confidence": c.confidence,
                "uncertainty_score": c.uncertainty_score,
                "matching_method": c.matching_method,
                "missing_factors": c.missing_factors,
                "rationale": c.rationale,
                "source_artifact_id": c.source_artifact_id,
                "target_artifact_id": c.target_artifact_id,
                "supporting_evidence_ids": c.supporting_evidence_ids,
            }
            for c in corrs
        ],
        "contradictions": contradictions,
        "evidence_gaps": evidence_gaps,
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


def approve_sis_version(
    db: Session,
    *,
    sis: SISVersion,
    actor: User,
    force_partial: bool = False,
) -> SISVersion:
    if actor.role not in (Role.LEAD_INVESTIGATOR, Role.REVIEWER):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only lead_investigator or reviewer may approve an investigation reconstruction.",
        )
    require_intact_audit_chain(db, organization_id=sis.organization_id, operation_name="sis.approve")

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

    # Pre-SIS completeness check against current case evidence fingerprint
    live_ev_hash = compute_case_evidence_version_hash(db, case_id=sis.case_id)
    sis_ev_hash = (sis.state_payload or {}).get("evidence_version_hash")
    if sis_ev_hash and sis_ev_hash != live_ev_hash:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "STALE_EVIDENCE",
                "message": "Evidence or authorization state changed after this SIS snapshot was built. Re-run agents and synthesize a fresh SIS before approving.",
            },
        )

    barrier_status = (sis.state_payload or {}).get("barrier_status")
    if barrier_status == "BARRIER_INCOMPLETE" and not force_partial:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "BARRIER_INCOMPLETE",
                "message": "Agent observation batching was partial/incomplete (artifacts skipped or partial batch failure). Run exhaustive analysis or pass force_partial=true to explicitly attest.",
                "barrier_warnings": (sis.state_payload or {}).get("barrier_warnings", []),
            },
        )

    # Runtime Governance Gate (Gamma_ref >= 0.95 and Gamma_unsup <= 0.05)
    gov = (sis.state_payload or {}).get("governance_metrics") or {}
    if not gov.get("governance_gates_passed", False):
        record_audit_event(
            db,
            organization_id=sis.organization_id,
            case_id=sis.case_id,
            actor_id=actor.id,
            actor_role=actor.role.value,
            action="sis.approve.blocked_by_governance",
            resource_type="sis_version",
            resource_id=sis.id,
            metadata={
                "version_number": sis.version_number,
                "gamma_ref": gov.get("gamma_ref"),
                "gamma_unsup": gov.get("gamma_unsup"),
                "cross_case_violations": len(gov.get("cross_case_violations", [])),
                "reason": "Governance threshold violation: Gamma_ref < 0.95, Gamma_unsup > 0.05, or cross-case reference detected",
            },
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "GOVERNANCE_GATE_VIOLATION",
                "message": (
                    f"Runtime governance validation failed: Gamma_ref={gov.get('gamma_ref', 0.0)} (required >= 0.95), "
                    f"Gamma_unsup={gov.get('gamma_unsup', 1.0)} (required <= 0.05). "
                    f"Cross-case violations: {len(gov.get('cross_case_violations', []))}."
                ),
                "governance_metrics": gov,
            },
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
        metadata={
            "version_number": sis.version_number,
            "snapshot_hash": sis.snapshot_hash,
            "barrier_status": barrier_status,
            "force_partial_attested": bool(force_partial and barrier_status == "BARRIER_INCOMPLETE"),
            "governance_metrics": {
                "gamma_ref": gov.get("gamma_ref"),
                "gamma_unsup": gov.get("gamma_unsup"),
                "governance_gates_passed": True,
            },
        },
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


def _latest_agent_runs(db: Session, case_id: str) -> list[AgentExecution]:
    rows = db.execute(
        select(AgentExecution)
        .where(AgentExecution.case_id == case_id)
        .order_by(AgentExecution.version.desc(), AgentExecution.created_at.desc())
    ).scalars().all()
    seen: set[str] = set()
    latest: list[AgentExecution] = []
    for r in rows:
        if r.agent_name not in seen:
            seen.add(r.agent_name)
            latest.append(r)
    return latest


def _latest_correlations(db: Session, case_id: str) -> list[CorrelationLink]:
    latest_ver = db.execute(
        select(func.max(CorrelationLink.version)).where(CorrelationLink.case_id == case_id)
    ).scalar_one_or_none()
    if latest_ver is None:
        return []
    return list(
        db.execute(
            select(CorrelationLink)
            .where(CorrelationLink.case_id == case_id, CorrelationLink.version == latest_ver)
            .order_by(CorrelationLink.confidence.desc())
        )
        .scalars()
        .all()
    )


def build_case_xai_dossier(db: Session, *, case: Case) -> dict[str, Any]:
    """
    Build a 100% evidence-anchored XAI dossier uniting epistemic taxonomy counts,
    finding provenance, correlation proof chains, counterfactual alternatives,
    and SIS snapshot challenges — zero fabricated metrics.
    """
    evidences = list(
        db.execute(
            select(EvidenceItem)
            .where(EvidenceItem.case_id == case.id)
            .order_by(EvidenceItem.registered_at.asc())
        )
        .scalars()
        .all()
    )
    ev_by_id = {e.id: e for e in evidences}

    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord).where(NormalizedArtifactRecord.case_id == case.id)
        )
        .scalars()
        .all()
    )
    art_by_id = {a.id: a for a in artifacts}

    agent_runs = _latest_agent_runs(db, case.id)
    corrs = _latest_correlations(db, case.id)

    latest_sis = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id).order_by(SISVersion.version_number.desc())
    ).scalars().first()
    challenges = list(
        db.execute(
            select(InvestigatorChallenge)
            .where(InvestigatorChallenge.case_id == case.id)
            .order_by(InvestigatorChallenge.created_at.desc())
        )
        .scalars()
        .all()
    )
    audit_res = verify_audit_chain(db, organization_id=case.organization_id)

    taxonomy = {
        "CAUSAL_DEPENDENCY": 0,
        "CORRELATIONAL_ASSOCIATION": 0,
        "COINCIDENTAL_NOISE": 0,
        "AMBIGUOUS_UNKNOWN": 0,
    }
    corr_items: list[dict[str, Any]] = []
    for c in corrs:
        lbl = c.epistemic_label or "AMBIGUOUS_UNKNOWN"
        taxonomy[lbl] = taxonomy.get(lbl, 0) + 1
        src_art = art_by_id.get(c.source_artifact_id)
        dst_art = art_by_id.get(c.target_artifact_id)
        missing = list(c.missing_factors or [])
        if c.causation_established:
            proof_summary = (
                f"Causation established via {c.matching_method or c.link_type} with verified multi-factor identity "
                f"and corroborating provenance across artifacts."
            )
            counterfactual = (
                "If shared entity identity, verified process lineage, or cryptographic hash continuity were absent, "
                "this link would be downgraded to CORRELATIONAL_ASSOCIATION or AMBIGUOUS_UNKNOWN."
            )
        elif lbl == "CORRELATIONAL_ASSOCIATION":
            proof_summary = (
                f"Causation NOT established ({c.matching_method or c.link_type}). Co-occurrence or temporal proximity "
                f"alone cannot assert direct causality without: {', '.join(missing) if missing else 'verifying missing factors'}."
            )
            counterfactual = (
                "To promote this association to CAUSAL_DEPENDENCY, obtain verified parent/child process lineage, "
                "socket-to-PID memory linkage, or cryptographic hash match."
            )
        else:
            proof_summary = (
                f"Classified {lbl} (uncertainty={round(float(c.uncertainty_score), 3)}). "
                f"Missing factors: {', '.join(missing) if missing else 'insufficient corroborating provenance'}."
            )
            counterfactual = (
                "Examiner review or additional forensic collection (memory/disk/EVTX) is required to resolve ambiguity."
            )

        corr_items.append(
            {
                "id": c.id,
                "link_type": c.link_type,
                "epistemic_label": lbl,
                "causation_established": bool(c.causation_established),
                "confidence": round(float(c.confidence), 3),
                "uncertainty_score": round(float(c.uncertainty_score), 3),
                "matching_method": c.matching_method or "UNSPECIFIED",
                "missing_factors": missing,
                "rationale": c.rationale,
                "why_causal_or_blocked": proof_summary,
                "counterfactual": counterfactual,
                "source_artifact_id": c.source_artifact_id,
                "target_artifact_id": c.target_artifact_id,
                "source_artifact": (
                    {
                        "id": src_art.id,
                        "domain": src_art.artifact_domain,
                        "type": src_art.artifact_type,
                        "summary": src_art.summary,
                        "source_filename": src_art.source_filename,
                        "source_locator": src_art.source_locator,
                        "event_timestamp": src_art.event_timestamp.isoformat() if src_art.event_timestamp else None,
                        "time_provenance": (src_art.payload or {}).get("_time_provenance"),
                    }
                    if src_art
                    else None
                ),
                "target_artifact": (
                    {
                        "id": dst_art.id,
                        "domain": dst_art.artifact_domain,
                        "type": dst_art.artifact_type,
                        "summary": dst_art.summary,
                        "source_filename": dst_art.source_filename,
                        "source_locator": dst_art.source_locator,
                        "event_timestamp": dst_art.event_timestamp.isoformat() if dst_art.event_timestamp else None,
                        "time_provenance": (dst_art.payload or {}).get("_time_provenance"),
                    }
                    if dst_art
                    else None
                ),
                "supporting_evidence_ids": list(c.supporting_evidence_ids or []),
            }
        )

    finding_items: list[dict[str, Any]] = []
    observed_facts_count = 0
    agent_inferences_count = 0
    hypotheses_count = 0

    for ar in agent_runs:
        out = ar.structured_output or {}
        det = out.get("deterministic_findings") or []
        ai_block = out.get("ai_interpretation") or out.get("ai_synthesis") or {}
        ai_list = ai_block.get("findings") or []

        for idx, f in enumerate(det):
            if not isinstance(f, dict):
                continue
            observed_facts_count += 1
            fid = str(f.get("finding_id") or f"{ar.agent_name}-DET-{idx + 1}")
            supp_ids = [str(x) for x in (f.get("supporting_artifact_ids") or f.get("artifact_ids") or []) if str(x) in art_by_id]
            supp_arts = [
                {
                    "id": art_by_id[aid].id,
                    "evidence_id": art_by_id[aid].evidence_id,
                    "domain": art_by_id[aid].artifact_domain,
                    "type": art_by_id[aid].artifact_type,
                    "source_filename": art_by_id[aid].source_filename,
                    "source_locator": art_by_id[aid].source_locator,
                    "extraction_tool": art_by_id[aid].extraction_tool,
                    "event_timestamp": art_by_id[aid].event_timestamp.isoformat() if art_by_id[aid].event_timestamp else None,
                    "time_provenance": (art_by_id[aid].payload or {}).get("_time_provenance"),
                    "summary": art_by_id[aid].summary,
                }
                for aid in supp_ids[:8]
            ]
            finding_items.append(
                {
                    "id": fid,
                    "agent_name": ar.agent_name,
                    "agent_status": ar.status.value,
                    "source_kind": "OBSERVED_FACT",
                    "epistemic_category": "Observed Forensic Artifact",
                    "title": f.get("title") or "Deterministic Extraction Fact",
                    "statement": f.get("statement") or "",
                    "confidence": f.get("confidence", 1.0),
                    "supporting_artifact_ids": supp_ids,
                    "supporting_artifacts": supp_arts,
                    "limitations": list(ar.limitations or []),
                    "counterfactual_analysis": (
                        f"Directly parsed from vault working copy via {supp_arts[0]['extraction_tool']}"
                        if supp_arts
                        else "Deterministic parser finding recorded in agent structured output."
                    ),
                    "model_metadata": {
                        "provider": ar.provider or "deterministic_parser",
                        "model_name": ar.model_name,
                        "adapter_name": ar.adapter_name,
                        "execution_id": ar.execution_id,
                        "investigation_run_id": ar.investigation_run_id,
                    },
                }
            )

        for idx, hf in enumerate(ai_list):
            if not isinstance(hf, dict):
                continue
            hypotheses_count += 1
            agent_inferences_count += 1
            fid = str(hf.get("finding_id") or f"{ar.agent_name}-AI-{idx + 1}")
            supp_ids = [str(x) for x in (hf.get("supporting_artifact_ids") or []) if str(x) in art_by_id]
            supp_arts = [
                {
                    "id": art_by_id[aid].id,
                    "evidence_id": art_by_id[aid].evidence_id,
                    "domain": art_by_id[aid].artifact_domain,
                    "type": art_by_id[aid].artifact_type,
                    "source_filename": art_by_id[aid].source_filename,
                    "source_locator": art_by_id[aid].source_locator,
                    "extraction_tool": art_by_id[aid].extraction_tool,
                    "event_timestamp": art_by_id[aid].event_timestamp.isoformat() if art_by_id[aid].event_timestamp else None,
                    "time_provenance": (art_by_id[aid].payload or {}).get("_time_provenance"),
                    "summary": art_by_id[aid].summary,
                }
                for aid in supp_ids[:8]
            ]
            finding_items.append(
                {
                    "id": fid,
                    "agent_name": ar.agent_name,
                    "agent_status": ar.status.value,
                    "source_kind": "MODEL_HYPOTHESIS",
                    "epistemic_category": "Agent Hypothesis (Model Inference)",
                    "title": hf.get("title") or f"{ar.agent_name} Hypothesis {idx + 1}",
                    "statement": hf.get("statement") or json.dumps(hf, default=str),
                    "confidence": hf.get("confidence", 0.5),
                    "supporting_artifact_ids": supp_ids,
                    "supporting_artifacts": supp_arts,
                    "limitations": list(hf.get("limitations") or ar.limitations or ["Model hypothesis must be corroborated against extracted artifacts."]),
                    "counterfactual_analysis": (
                        hf.get("alternative_explanation")
                        or "Represents an AI hypothesis constrained by observed domain artifacts; requires human review and corroboration."
                    ),
                    "model_metadata": {
                        "provider": ar.provider,
                        "model_name": ar.model_name,
                        "adapter_name": ar.adapter_name,
                        "execution_id": ar.execution_id,
                        "investigation_run_id": ar.investigation_run_id,
                    },
                }
            )

    sis_state = latest_sis.state_payload if latest_sis else {}
    sis_xai = latest_sis.xai_trace if latest_sis else {}
    sis_claims = list(sis_xai.get("claims") or [])
    unresolved_count = (
        len(sis_state.get("unresolved_timeline_events") or [])
        + taxonomy.get("AMBIGUOUS_UNKNOWN", 0)
        + sum(
            1
            for ar in agent_runs
            if ar.status.value in {"NOT_IN_SCOPE", "INSUFFICIENT_EVIDENCE", "FAILED", "DETERMINISTIC_COMPLETE_MODEL_OFFLINE"}
        )
    )

    return {
        "case_id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "scenario_type": case.scenario_type.value,
        "sis_version": latest_sis.version_number if latest_sis else None,
        "sis_status": latest_sis.status.value if latest_sis else "NONE",
        "sis_snapshot_hash": latest_sis.snapshot_hash if latest_sis else None,
        "barrier_status": sis_state.get("barrier_status") or ("NO_SIS_SNAPSHOT" if not latest_sis else "UNKNOWN"),
        "audit_status": audit_res.get("status", "UNKNOWN"),
        "epistemic_taxonomy": taxonomy,
        "evidence_tier_breakdown": {
            "observed_facts": observed_facts_count or len(artifacts),
            "correlated_evidence": taxonomy["CAUSAL_DEPENDENCY"] + taxonomy["CORRELATIONAL_ASSOCIATION"],
            "agent_inferences": agent_inferences_count,
            "hypotheses": hypotheses_count + len(sis_claims),
            "unresolved_conclusions": unresolved_count,
        },
        "total_artifacts": len(artifacts),
        "evidence_summary": [
            {
                "id": e.id,
                "evidence_uid": e.evidence_uid,
                "filename": e.filename,
                "detected_type": e.detected_type,
                "sha256": e.sha256,
                "integrity_verified": e.integrity_verified,
                "is_encrypted_at_rest": e.is_encrypted_at_rest,
                "vault_key_id": e.vault_key_id,
            }
            for e in evidences
        ],
        "findings": finding_items,
        "correlations": corr_items,
        "claims": sis_claims,
        "challenges": [
            {
                "id": ch.id,
                "target_claim_id": ch.target_claim_id,
                "status": ch.status.value,
                "challenge_reason": ch.challenge_reason,
                "alternative_hypothesis": ch.alternative_hypothesis,
                "resolution_notes": ch.resolution_notes,
            }
            for ch in challenges
        ],
        "unknowns": list(sis_state.get("unknowns") or []),
        "limitations": list(sis_state.get("limitations") or []),
        "observation_accounting_summary": sis_state.get("observation_accounting_summary") or {},
        "timestamp_provenance_summary": sis_state.get("timestamp_provenance_summary") or {},
    }


def _build_case_synthesis_dossier(
    db: Session,
    *,
    case: Case,
    question: str,
    hits: list[dict[str, Any]],
) -> tuple[str, list[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Assemble a completely grounded, structured forensic dossier from live database state
    and case-scoped RAG chunks. Returns (answer_markdown, limitations, citations, xai_targets).
    """
    evidences = list(
        db.execute(
            select(EvidenceItem).where(EvidenceItem.case_id == case.id).order_by(EvidenceItem.registered_at.asc())
        )
        .scalars()
        .all()
    )
    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord)
            .where(NormalizedArtifactRecord.case_id == case.id)
            .order_by(NormalizedArtifactRecord.event_timestamp.asc().nulls_last())
        )
        .scalars()
        .all()
    )
    agent_runs = _latest_agent_runs(db, case.id)
    corrs = _latest_correlations(db, case.id)
    latest_sis = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id).order_by(SISVersion.version_number.desc())
    ).scalars().first()
    challenges = list(
        db.execute(select(InvestigatorChallenge).where(InvestigatorChallenge.case_id == case.id)).scalars().all()
    )
    audit_status = verify_audit_chain(db, organization_id=case.organization_id).get("status", "UNKNOWN")

    limitations: list[str] = []
    q_lower = question.lower().strip()
    is_overview = any(
        tok in q_lower
        for tok in [
            "explain about",
            "about this case",
            "about the case",
            "case overview",
            "summarize",
            "summary",
            "what happened",
            "tell me about",
            "case brief",
            "walkthrough",
            "walk through",
            "full explanation",
        ]
    )
    is_timeline = any(tok in q_lower for tok in ["timeline", "chronolog", "sequence", "timestamp", "timestomp", "utc", "when "])
    is_causal_xai = any(
        tok in q_lower
        for tok in ["causal", "why ", "blocked", "unresolved", "ambiguous", "unknown", "challenge", "barrier", "gap", "xai", "explain why"]
    )
    is_custody = any(tok in q_lower for tok in ["custody", "hash", "sha256", "vault", "encrypt", "audit", "tamper"])

    xai_targets: list[dict[str, Any]] = []
    synthetic_citations: list[dict[str, Any]] = list(hits)

    # Collect verified observed facts from agents & artifacts
    det_facts: list[tuple[str, str, str, list[str]]] = []
    for ar in agent_runs:
        out = ar.structured_output or {}
        for idx, f in enumerate(out.get("deterministic_findings") or []):
            if isinstance(f, dict) and f.get("statement"):
                fid = str(f.get("finding_id") or f"{ar.agent_name}-DET-{idx + 1}")
                det_facts.append(
                    (
                        ar.agent_name,
                        str(f.get("title") or "Observed Fact"),
                        str(f.get("statement")),
                        [str(x) for x in (f.get("supporting_artifact_ids") or [])],
                    )
                )
                if len(xai_targets) < 5:
                    xai_targets.append(
                        {
                            "target_type": "finding",
                            "target_id": fid,
                            "label": str(f.get("title") or fid),
                            "agent_name": ar.agent_name,
                        }
                    )

    for c in corrs[:3]:
        xai_targets.append(
            {
                "target_type": "correlation",
                "target_id": c.id,
                "label": f"{c.link_type} ({c.epistemic_label})",
                "epistemic_label": c.epistemic_label,
            }
        )

    # Ensure evidence citation traceability even when RAG returns 0 lexical hits
    if not synthetic_citations and evidences:
        for ev in evidences[:4]:
            synthetic_citations.append(
                {
                    "domain": ev.detected_type or "custody",
                    "source_locator": f"vault://{ev.filename}",
                    "evidence_id": ev.id,
                    "score": 1.0,
                    "text": f"{ev.filename} ({ev.detected_type}, {ev.file_size_bytes} B, sha256={ev.sha256[:16]}..., custody={ev.custody_status})",
                }
            )

    domain_counts: dict[str, int] = {}
    anchored_arts: list[NormalizedArtifactRecord] = []
    unresolved_arts: list[NormalizedArtifactRecord] = []
    for a in artifacts:
        domain_counts[a.artifact_domain] = domain_counts.get(a.artifact_domain, 0) + 1
        if a.event_timestamp:
            anchored_arts.append(a)
        else:
            unresolved_arts.append(a)

    causal_corrs = [c for c in corrs if c.epistemic_label == "CAUSAL_DEPENDENCY"]
    assoc_corrs = [c for c in corrs if c.epistemic_label == "CORRELATIONAL_ASSOCIATION"]
    ambig_corrs = [c for c in corrs if c.epistemic_label in {"AMBIGUOUS_UNKNOWN", "COINCIDENTAL_NOISE"}]

    sis_state = latest_sis.state_payload if latest_sis else {}
    unknowns_list = list(sis_state.get("unknowns") or [])
    for ar in agent_runs:
        if ar.status.value == "NOT_IN_SCOPE":
            unknowns_list.append(f"{ar.agent_name}: NOT_IN_SCOPE (no evidence in this domain)")
        elif ar.status.value == "DETERMINISTIC_COMPLETE_MODEL_OFFLINE":
            limitations.append(f"{ar.agent_name}: model inference offline; findings are deterministic facts only.")
    for lim in sis_state.get("limitations") or []:
        limitations.append(str(lim))

    # Empty / pre-extraction case handling
    if not evidences and not artifacts and not hits:
        limitations.append("No evidence items uploaded or extracted in this case yet.")
        ans = (
            f"### Case Overview: {case.case_number} — {case.title}\n"
            f"- **Scenario / Status:** `{case.scenario_type.value}` · `{case.status}` · Audit Ledger: `{audit_status}`\n"
            f"- **Description:** {case.description or 'No description provided.'}\n\n"
            f"### Current State\n"
            f"No forensic evidence files have been registered or extracted into this case yet. "
            f"Upload evidence in **02 Evidence & Vault**, authorize examination, and run extraction/reconstruction before querying case findings."
        )
        return ans, list(dict.fromkeys(limitations)), [], xai_targets

    sections: list[str] = []
    if is_overview or (not hits and (evidences or artifacts or agent_runs)):
        sis_label = f"SIS v{latest_sis.version_number} ({latest_sis.status.value})" if latest_sis else "No SIS Snapshot Built Yet"
        sections.append(
            f"### Case Overview: {case.case_number} — {case.title}\n"
            f"- **Scenario / Provider / State:** `{case.scenario_type.value}` · provider=`{case.selected_inference_provider.value}` · `{sis_label}` · Audit Ledger=`{audit_status}`\n"
            f"- **Scope Description:** {case.description or 'Not specified'}"
        )

        if evidences:
            ev_lines = [
                f"- `{e.evidence_uid}` **{e.filename}** (`{e.detected_type}`, {e.file_size_bytes} B) — "
                f"SHA-256 `{e.sha256[:16]}…`, Custody=`{e.custody_status}`, "
                f"ExamAuth=`{e.examination_authorized}`, VaultEncrypted=`{e.is_encrypted_at_rest}`"
                for e in evidences
            ]
            sections.append("### Evidence & Cryptographic Custody\n" + "\n".join(ev_lines))

        if artifacts:
            dom_str = ", ".join(f"{k}: {v}" for k, v in sorted(domain_counts.items()))
            sections.append(
                f"### Observed Forensic Artifacts ({len(artifacts)} Normalized)\n"
                f"- **Domain Coverage:** {dom_str}\n"
                f"- **Temporal Anchoring:** {len(anchored_arts)} anchored UTC event(s); {len(unresolved_arts)} unresolved/unspecified timestamp event(s)."
            )

        if anchored_arts:
            tl_lines = [
                f"- `{a.event_timestamp.isoformat()}` [{a.artifact_domain}] **{a.source_filename}** (`{a.source_locator}`): {a.summary}"
                for a in anchored_arts[:8]
            ]
            sections.append("### Reconstructed Anchored UTC Timeline\n" + "\n".join(tl_lines))

        if det_facts:
            fact_lines = [f"- **[{ag}] {title}:** {stmt}" for ag, title, stmt, _ in det_facts[:8]]
            sections.append("### Verified Multi-Agent Observed Facts\n" + "\n".join(fact_lines))

        if corrs:
            corr_lines = [
                f"- `{c.epistemic_label}` (`{c.link_type}`, conf={c.confidence:.2f}, causation=`{c.causation_established}`): {c.rationale}"
                for c in corrs[:8]
            ]
            sections.append(
                f"### Epistemic Correlation Summary ({len(causal_corrs)} Causal · {len(assoc_corrs)} Correlational · {len(ambig_corrs)} Ambiguous/Noise)\n"
                + "\n".join(corr_lines)
            )

        if agent_runs:
            ag_lines = [f"- **{ar.agent_name}:** `{ar.status.value}`" for ar in agent_runs]
            sections.append("### Multi-Agent Scope & Completeness\n" + "\n".join(ag_lines))

        if unknowns_list or unresolved_arts or challenges:
            uk_lines = [f"- {u}" for u in dict.fromkeys(unknowns_list[:8])]
            if unresolved_arts:
                uk_lines.append(
                    f"- {len(unresolved_arts)} artifact(s) carry ambiguous/unspecified timezone metadata and are excluded from UTC causal ordering."
                )
            if challenges:
                open_c = [c for c in challenges if c.status.value == "OPEN"]
                uk_lines.append(f"- Investigator Challenges: {len(challenges)} total ({len(open_c)} OPEN).")
            sections.append("### Known Unknowns & Forensic Caveats\n" + "\n".join(uk_lines))

        if hits:
            hit_lines = [
                f"- [{h.get('domain')}] `{h.get('source_locator')}` (score={h.get('score')}): {h.get('text', '')[:220]}"
                for h in hits[:4]
            ]
            sections.append("### Top Vector Retrieval Chunks\n" + "\n".join(hit_lines))

        return "\n\n".join(sections), list(dict.fromkeys(limitations)), synthetic_citations[:6], xai_targets

    if is_timeline:
        tl_lines = [
            f"- `{a.event_timestamp.isoformat()}` [{a.artifact_domain}] {a.summary} (`{a.source_locator}`)"
            for a in anchored_arts[:12]
        ] or ["- No anchored UTC events extracted yet."]
        un_lines = [
            f"- [{a.artifact_domain}] `{(a.payload or {}).get('_time_provenance', {}).get('timezone_confidence', 'UNSPECIFIED')}`: {a.summary}"
            for a in unresolved_arts[:6]
        ]
        sections.append("### Chronological Anchored UTC Timeline\n" + "\n".join(tl_lines))
        if un_lines:
            sections.append("### Segregated Ambiguous / Unresolved Time Events (Excluded from UTC Ordering)\n" + "\n".join(un_lines))
    elif is_custody:
        ev_lines = [
            f"- **{e.filename}** (`{e.evidence_uid}`): sha256=`{e.sha256}`, encrypted=`{e.is_encrypted_at_rest}` (key=`{e.vault_key_id or 'none'}`), integrity_verified=`{e.integrity_verified}`, remote_authorized=`{e.remote_transfer_authorized}`"
            for e in evidences
        ]
        sections.append(f"### Chain of Custody & Ledger Integrity (`{audit_status}`)\n" + ("\n".join(ev_lines) or "- No evidence registered."))
    elif is_causal_xai:
        c_lines = [
            f"- `{c.epistemic_label}` (`{c.link_type}`, causation=`{c.causation_established}`, missing={c.missing_factors}): {c.rationale}"
            for c in corrs[:10]
        ] or ["- No correlation links generated yet."]
        sections.append("### Causality Proof & Blocked/Unresolved Factors\n" + "\n".join(c_lines))
        if unknowns_list:
            sections.append("### Open Gaps & Barriers\n" + "\n".join(f"- {u}" for u in dict.fromkeys(unknowns_list[:8])))

    if hits:
        top = hits[:4]
        rag_lines = [
            f"Grounded answer from {len(top)} case-scoped retrieval hit(s) (SIS v{latest_sis.version_number if latest_sis else 'N/A'}):"
        ]
        for idx, h in enumerate(top, start=1):
            rag_lines.append(
                f"[{idx}] ({h.get('domain')}, locator={h.get('source_locator')}, evidence_id={h.get('evidence_id')}, score={h.get('score')}): {h.get('text', '')[:280]}"
            )
        sections.append("\n".join(rag_lines))

    if not sections:
        sections.append(
            "No matching forensic chunks were found in this case's indexed vector store. "
            "Run extraction and RAG indexing first, or inspect missing-domain unknowns."
        )
        return "\n".join(sections), ["No matching indexed evidence chunks found for this query."], [], xai_targets

    return "\n\n".join(sections), list(dict.fromkeys(limitations)), synthetic_citations[:6], xai_targets


def answer_investigator_question(
    db: Session,
    *,
    case: Case,
    question: str,
    conversation_history: Optional[list[dict[str, str]]] = None,
    allow_llm: bool = False,
) -> dict[str, Any]:
    """
    Dual-mode evidence-grounded Investigator Chatbot Q&A:
    1. Deterministically synthesizes full Case Overview, Timeline, Custody, Epistemic XAI,
       or entity-specific answers backed by live SQL records + case-scoped RAG.
    2. When `allow_llm=True` and the case's configured inference provider is actively
       online and transfer-authorized, refines prose strictly from the grounded dossier.
       Never fabricates evidence or silently switches providers.
    """
    hits = query_case_rag(case=case, query_text=question, top_k=6)
    latest_sis = db.execute(
        select(SISVersion).where(SISVersion.case_id == case.id).order_by(SISVersion.version_number.desc())
    ).scalars().first()

    deterministic_answer, limitations, citations, xai_targets = _build_case_synthesis_dossier(
        db, case=case, question=question, hits=hits
    )

    grounded = bool(hits or citations)
    if not allow_llm:
        return {
            "question": question,
            "grounded": grounded,
            "answer": deterministic_answer,
            "citations": citations,
            "sis_version": latest_sis.version_number if latest_sis else None,
            "limitations": limitations,
            "inference_used": False,
            "provider": None,
            "mode": "deterministic",
            "recommended_xai_targets": xai_targets,
        }

    # Check inference availability and remote authorization gate cleanly
    try:
        from app.services.inference_gateway import InferenceGateway

        gw = InferenceGateway()
        pname = case.selected_inference_provider.value
        statuses = {s["provider"]: s for s in gw.get_provider_statuses()}
        pstatus = statuses.get(pname, {})
        evidences = list(
            db.execute(select(EvidenceItem).where(EvidenceItem.case_id == case.id)).scalars().all()
        )
        remote_required = pname in {"colab_gpu", "prod_gpu"}
        remote_authorized = all(bool(e.remote_transfer_authorized) for e in evidences) if evidences else True

        if not pstatus.get("available"):
            limitations.append(
                f"Configured provider '{pname}' is currently offline ({pstatus.get('details', 'unavailable')}); served grounded deterministic synthesis."
            )
        elif remote_required and not remote_authorized:
            limitations.append(
                f"Remote provider '{pname}' blocked because not all case evidence has remote_transfer_authorized=True; served deterministic synthesis locally."
            )
        else:
            hist_snippet = "\n".join(
                f"{m.get('role', 'user')}: {str(m.get('content', ''))[:300]}"
                for m in (conversation_history or [])[-4:]
                if isinstance(m, dict)
            )
            system_prompt = (
                "You are Agentic Sherlock AI. Summarize and answer the investigator question STRICTLY from the "
                "PROVIDED GROUNDED FORENSIC DOSSIER below. Return valid JSON: "
                "{\"summary_answer\": \"...\", \"cited_facts\": [\"...\"]}. "
                "Do NOT invent hosts, IPs, hashes, processes, or causal claims outside the dossier."
            )
            user_prompt = (
                f"Investigator Question: {question}\n\n"
                + (f"Recent Context:\n{hist_snippet}\n\n" if hist_snippet else "")
                + f"GROUNDED FORENSIC DOSSIER:\n{deterministic_answer[:5000]}"
            )
            resp = gw.invoke(
                provider_name=pname,
                agent_name="Supervisor",
                adapter_name="base_cybersecurity",
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                evidence_ids=[e.id for e in evidences],
                remote_transfer_authorized=remote_authorized if remote_required else True,
            )
            if resp.status == "COMPLETED" and resp.structured_json:
                llm_summary = str(resp.structured_json.get("summary_answer") or "").strip()
                if llm_summary:
                    combined = (
                        f"{llm_summary}\n\n"
                        f"---\n### Grounded Forensic Dossier & Citations\n{deterministic_answer}"
                    )
                    return {
                        "question": question,
                        "grounded": grounded,
                        "answer": combined,
                        "citations": citations,
                        "sis_version": latest_sis.version_number if latest_sis else None,
                        "limitations": list(dict.fromkeys(limitations)),
                        "inference_used": True,
                        "provider": resp.provider,
                        "mode": "llm_refined",
                        "recommended_xai_targets": xai_targets,
                    }
            if resp.failure_details:
                limitations.append(f"LLM refinement skipped ({resp.failure_details}); served deterministic synthesis.")
    except Exception as exc:
        limitations.append(f"Inference gateway check fell back to deterministic synthesis: {exc}")

    return {
        "question": question,
        "grounded": grounded,
        "answer": deterministic_answer,
        "citations": citations,
        "sis_version": latest_sis.version_number if latest_sis else None,
        "limitations": list(dict.fromkeys(limitations)),
        "inference_used": False,
        "provider": None,
        "mode": "deterministic",
        "recommended_xai_targets": xai_targets,
    }
