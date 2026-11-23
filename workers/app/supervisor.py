"""Parallel H-MACFR Supervisor domain agent execution with bounded batching and strict ID accounting."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Optional
import uuid

from workers.app.agents import (
    FIVE_FORENSIC_AGENTS,
    AgentSpec,
    build_batched_agent_prompts,
    extract_deterministic_facts,
    validate_batch_assessments,
)


def run_parallel_domain_agents(
    *,
    case_id: str,
    scenario_type: str,
    provider: str,
    artifacts: list[dict[str, Any]],
    evidence_remote_flags: dict[str, bool],
    infer_fn: Callable[[AgentSpec, str, str, list[str], bool], dict[str, Any]],
    batch_size: int = 20,
    max_batches: int = 10,
    exhaustive_batches: bool = False,
    investigation_run_id: Optional[str] = None,
) -> dict[str, dict[str, Any]]:
    """Execute the 5 independent H-MACFR domain agents concurrently with bounded observation batching.

    Enforces:
    - Domain isolation & honest NOT_IN_SCOPE when zero domain artifacts exist
    - Explicit remote_transfer_authorized gating per contributing evidence_id
    - Bounded deterministic batching (replaces legacy [:40] truncation) with exact skipped/failed accounting
    - Strict per-batch artifact_id validation (missing IDs -> UNASSESSED_BY_MODEL, unknown quarantined)
    - Sanitized prompt audit trail per batch
    """
    parent_run_id = investigation_run_id or str(uuid.uuid4())

    def _run_one(spec: AgentSpec) -> tuple[str, dict[str, Any]]:
        scoped = [a for a in artifacts if a.get("artifact_domain") in spec.domain_scopes]
        if not scoped:
            return spec.agent_name, {
                "agent_name": spec.agent_name,
                "adapter_name": spec.adapter_name,
                "status": "NOT_IN_SCOPE",
                "provider": provider,
                "model_name": None,
                "runtime_version": None,
                "quantization": None,
                "execution_id": str(uuid.uuid4()),
                "investigation_run_id": parent_run_id,
                "batch_manifest": {
                    "batch_size": batch_size,
                    "max_batches": max_batches,
                    "exhaustive": exhaustive_batches,
                    "batches_executed": 0,
                    "batches_total_available": 0,
                    "observation_accounting": {
                        "total_artifacts": 0,
                        "analyzed_count": 0,
                        "model_assessed_count": 0,
                        "unassessed_by_model_count": 0,
                        "skipped_count": 0,
                        "failed_batch_count": 0,
                        "skipped_artifact_ids": [],
                        "quarantined_unknown_ids": [],
                        "duplicate_artifact_ids": [],
                    },
                    "prompt_audit": [],
                },
                "input_references": [],
                "output_references": [],
                "structured_output": {
                    "model_reasoning_status": "NOT_APPLICABLE",
                    "findings": [],
                    "entities": [],
                    "timeline": [],
                    "artifact_assessments": {},
                },
                "limitations": [f"No extracted artifacts in domain scope {spec.domain_scopes}."],
                "failure_details": None,
            }

        ev_ids = sorted({str(a["evidence_id"]) for a in scoped})
        art_ids = [str(a["id"]) for a in scoped]
        all_remote_ok = all(evidence_remote_flags.get(eid, False) for eid in ev_ids)
        det = extract_deterministic_facts(spec, scoped)

        batches, skipped_ids, total_batches_available = build_batched_agent_prompts(
            spec=spec,
            case_id=case_id,
            scenario_type=scenario_type,
            artifacts=scoped,
            batch_size=batch_size,
            max_batches=max_batches,
            exhaustive=exhaustive_batches,
        )

        merged_findings: list[Any] = []
        merged_entities: list[Any] = []
        merged_unknowns: list[Any] = []
        merged_alts: list[Any] = []
        raw_texts: list[str] = []

        artifact_assessments: dict[str, dict[str, Any]] = {}
        quarantined_unknown: set[str] = set()
        duplicate_ids: set[str] = set()
        prompt_audit: list[dict[str, Any]] = []
        failed_batches: list[dict[str, Any]] = []

        batch_statuses: list[str] = []
        last_model_name: Optional[str] = None
        last_runtime_ver: Optional[str] = None
        last_quant: Optional[str] = None
        last_exec_id: Optional[str] = None
        last_failure_detail: Optional[str] = None

        for b in batches:
            inf_res = infer_fn(spec, b["prompt"], provider, b["evidence_ids"], all_remote_ok)
            b_status = str(inf_res.get("status") or "FAILED")
            batch_statuses.append(b_status)
            last_exec_id = inf_res.get("execution_id") or last_exec_id
            last_model_name = inf_res.get("model_name") or last_model_name
            last_runtime_ver = inf_res.get("runtime_version") or last_runtime_ver
            last_quant = inf_res.get("quantization") or last_quant
            if inf_res.get("failure_details"):
                last_failure_detail = str(inf_res["failure_details"])

            prompt_audit.append(
                {
                    "batch_index": b["batch_index"],
                    "batch_total": b["batch_total"],
                    "execution_id": inf_res.get("execution_id"),
                    "status": b_status,
                    "artifact_count": len(b["artifact_ids"]),
                    "artifact_ids": b["artifact_ids"],
                    "prompt_sha256": b["prompt_sha256"],
                    "prompt_chars": b["prompt_chars"],
                    "remote_transfer_authorized": all_remote_ok,
                    # Bounded sanitized preview strictly excluding secrets/host paths
                    "prompt_preview": b["prompt"][:600],
                }
            )

            if b_status == "COMPLETED":
                if inf_res.get("raw_text"):
                    raw_texts.append(str(inf_res["raw_text"]))
                sjson = inf_res.get("structured_json")
                if isinstance(sjson, dict):
                    merged_findings.extend(sjson.get("findings") or [])
                    merged_entities.extend(sjson.get("entities") or [])
                    merged_unknowns.extend(sjson.get("unknowns") or [])
                    merged_alts.extend(sjson.get("alternative_explanations") or [])

                val = validate_batch_assessments(b["artifact_ids"], sjson)
                artifact_assessments.update(val["assessments_by_id"])
                quarantined_unknown.update(val["unknown_ids"])
                duplicate_ids.update(val["duplicate_ids"])
            else:
                failed_batches.append(
                    {
                        "batch_index": b["batch_index"],
                        "status": b_status,
                        "artifact_ids": b["artifact_ids"],
                        "failure_details": inf_res.get("failure_details"),
                    }
                )
                for aid in b["artifact_ids"]:
                    artifact_assessments[aid] = {
                        "artifact_id": aid,
                        "verdict": "UNASSESSED_BY_MODEL",
                        "confidence": 0.0,
                        "rationale": f"Model batch {b['batch_index']} ended in {b_status}: {inf_res.get('failure_details') or 'provider offline'}",
                        "assessed": False,
                    }

        for aid in skipped_ids:
            artifact_assessments[aid] = {
                "artifact_id": aid,
                "verdict": "SKIPPED_BUDGET_CAP",
                "confidence": 0.0,
                "rationale": f"Excluded due to bounded batch budget (max_batches={max_batches}, batch_size={batch_size}). Re-run with exhaustive_batches=true to inspect.",
                "assessed": False,
            }

        # Derive honest aggregate status across executed batches
        if any(s == "COMPLETED" for s in batch_statuses):
            final_status = "COMPLETED"
        elif any(s == "BLOCKED" for s in batch_statuses):
            final_status = "BLOCKED"
        else:
            final_status = "FAILED"

        model_assessed_cnt = sum(1 for v in artifact_assessments.values() if v.get("assessed"))
        unassessed_cnt = sum(1 for v in artifact_assessments.values() if v.get("verdict") == "UNASSESSED_BY_MODEL")

        limitations: list[str] = []
        if skipped_ids:
            limitations.append(
                f"Bounded batch cap (max_batches={max_batches}, batch_size={batch_size}) analyzed {len(scoped) - len(skipped_ids)}/{len(scoped)} artifacts cleanly; {len(skipped_ids)} artifacts flagged SKIPPED_BUDGET_CAP."
            )
        if quarantined_unknown:
            limitations.append(
                f"Quarantined {len(quarantined_unknown)} unknown/unmatched artifact_id references returned by model output."
            )
        if duplicate_ids:
            limitations.append(
                f"Detected {len(duplicate_ids)} duplicate artifact_id assessment(s) within batch responses."
            )
        if failed_batches:
            limitations.append(
                f"{len(failed_batches)}/{len(batches)} model inference batch(es) unavailable ({last_failure_detail or final_status}); deterministic observations preserved."
            )

        accounting = {
            "total_artifacts": len(scoped),
            "analyzed_count": len(scoped) - len(skipped_ids),
            "model_assessed_count": model_assessed_cnt,
            "unassessed_by_model_count": unassessed_cnt,
            "skipped_count": len(skipped_ids),
            "failed_batch_count": len(failed_batches),
            "unknown_id_count": len(quarantined_unknown),
            "duplicate_id_count": len(duplicate_ids),
            "skipped_artifact_ids": skipped_ids,
            "quarantined_unknown_ids": sorted(quarantined_unknown),
            "duplicate_artifact_ids": sorted(duplicate_ids),
        }

        ai_interp: Optional[dict[str, Any]] = None
        if final_status == "COMPLETED":
            ai_interp = {
                "findings": merged_findings,
                "entities": merged_entities,
                "unknowns": list(dict.fromkeys(str(u) for u in merged_unknowns if u)),
                "alternative_explanations": list(dict.fromkeys(str(a) for a in merged_alts if a)),
                "quarantined_unknown_ids": sorted(quarantined_unknown),
                "batch_count": len(batches),
                "raw_response_count": len(raw_texts),
            }

        merged_output = {
            "model_reasoning_status": final_status,
            "deterministic_summary": det["summary"],
            "deterministic_findings": [f.model_dump() for f in det["findings"]],
            "extracted_entities": det["entities"],
            "timeline": det["timeline"],
            "ai_interpretation": ai_interp,
            "artifact_assessments": artifact_assessments,
            "observation_accounting": accounting,
        }

        return spec.agent_name, {
            "agent_name": spec.agent_name,
            "adapter_name": spec.adapter_name,
            "status": final_status,
            "provider": provider,
            "model_name": last_model_name,
            "runtime_version": last_runtime_ver,
            "quantization": last_quant,
            "execution_id": last_exec_id or str(uuid.uuid4()),
            "investigation_run_id": parent_run_id,
            "batch_manifest": {
                "batch_size": batch_size,
                "max_batches": max_batches,
                "exhaustive": exhaustive_batches,
                "batches_executed": len(batches),
                "batches_total_available": total_batches_available,
                "observation_accounting": accounting,
                "prompt_audit": prompt_audit,
                "failed_batches": failed_batches,
            },
            "input_references": art_ids,
            "output_references": ev_ids,
            "structured_output": merged_output,
            "limitations": limitations,
            "failure_details": last_failure_detail,
        }

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(_run_one, spec) for spec in FIVE_FORENSIC_AGENTS.values()]
        for fut in as_completed(futures):
            name, payload = fut.result()
            results[name] = payload
    return results
