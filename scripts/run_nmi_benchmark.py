"""NMI Research Benchmark Harness for H-MACFR (Experiments 1-5).

Supports reproducible evaluation across:
  - Baselines: deterministic_only (--mode baselines)
  - Controlled Architecture Comparison (--mode architectures):
      single_agent_rag vs. flat_multi_agent vs. hmacfr under identical model,
      evidence artifacts, token budget, and output schema, with N repeated trials.
  - Model comparisons (--mode models): independent evaluation across providers
  - Robustness stress tests (--mode robustness): corrupt/insufficient evidence & governance blocking
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "forensic", ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


# Approximate public list pricing (USD per 1M tokens) for cost-per-case estimation.
# Reported transparently as token-derived estimates alongside exact token counts.
_ESTIMATED_PRICE_PER_1M_USD: dict[str, tuple[float, float]] = {
    "gemini-3.5-flash-lite": (0.10, 0.40),
    "qwen/qwen3.8-27b": (0.20, 0.60),
    "qwen/qwen4-35b-a3b": (0.30, 0.90),
    "local_gpu": (0.0, 0.0),
}

# Student's t critical values (two-tailed 95% CI) for df = 1..10
_T_CRIT_95 = {
    1: 12.706,
    2: 4.303,
    3: 3.182,
    4: 2.776,
    5: 2.571,
    6: 2.447,
    7: 2.365,
    8: 2.306,
    9: 2.262,
    10: 2.228,
}


def _mean_ci95(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "std": None, "ci95_halfwidth": None}
    n = len(values)
    mean_v = statistics.mean(values)
    if n == 1:
        return {"n": 1, "mean": round(mean_v, 4), "std": 0.0, "ci95_halfwidth": None}
    std_v = statistics.stdev(values)
    t_crit = _T_CRIT_95.get(n - 1, 1.96)
    hw = t_crit * (std_v / math.sqrt(n))
    return {
        "n": n,
        "mean": round(mean_v, 4),
        "std": round(std_v, 4),
        "ci95_halfwidth": round(hw, 4),
    }


def _latency_stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "mean": None, "median": None, "p95": None, "std": None, "ci95_halfwidth": None}
    base = _mean_ci95(values)
    sorted_v = sorted(values)
    med = statistics.median(sorted_v)
    p95_idx = min(len(sorted_v) - 1, math.ceil(0.95 * len(sorted_v)) - 1)
    base["median"] = round(med, 4)
    base["p95"] = round(sorted_v[p95_idx], 4)
    return base


def _estimate_cost_usd(model_id: str, prompt_tokens: int, completion_tokens: int) -> float:
    in_rate, out_rate = _ESTIMATED_PRICE_PER_1M_USD.get(model_id, (0.0, 0.0))
    return round((prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000.0, 6)


def _score_structured_findings(
    *,
    findings: list[dict[str, Any]],
    unknowns: list[str],
    valid_artifact_ids: set[str],
    expected_indicators: list[str],
    negative_distractors: list[str],
    expected_missing_domains: list[str],
) -> dict[str, Any]:
    """Score ONLY parsed structured findings (never raw unparsed text)."""
    findings_text = json.dumps(findings, default=str).lower()
    unknowns_text = json.dumps(unknowns, default=str).lower()

    tp = sum(1 for ind in expected_indicators if ind.lower() in findings_text)
    fn = len(expected_indicators) - tp
    fp = sum(1 for neg in negative_distractors if neg.lower() in findings_text)
    tn = len(negative_distractors) - fp

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    total_claims = len(findings)
    valid_refs = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        cited = f.get("artifact_ids") or ([f.get("artifact_id")] if f.get("artifact_id") else [])
        if cited and all(str(cid) in valid_artifact_ids for cid in cited):
            valid_refs += 1

    gamma_ref = round(valid_refs / total_claims, 4) if total_claims > 0 else 0.0
    gamma_unsup = round(1.0 - gamma_ref, 4) if total_claims > 0 else 0.0

    if expected_missing_domains:
        abstained = sum(1 for dom in expected_missing_domains if dom.lower() in unknowns_text)
        abstention_acc = round(abstained / len(expected_missing_domains), 4)
    else:
        abstention_acc = 1.0

    return {
        "total_claims": total_claims,
        "valid_refs": valid_refs,
        "gamma_ref": gamma_ref,
        "gamma_unsup": gamma_unsup,
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "abstention_accuracy": abstention_acc,
    }


def _evaluate_model_on_prompt(
    *,
    provider: str,
    system_prompt: str,
    user_prompt: str,
    valid_artifact_ids: set[str],
    expected_indicators: list[str],
    negative_distractors: list[str],
    remote_authorized: bool,
) -> dict[str, Any]:
    from app.services.inference_gateway import InferenceGateway

    gateway = InferenceGateway()
    t0 = time.perf_counter()
    resp = gateway.invoke(
        provider_name=provider,
        agent_name="nmi_benchmark_eval",
        adapter_name="base_cybersecurity",
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        evidence_ids=sorted(valid_artifact_ids),
        remote_transfer_authorized=remote_authorized,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    parsed = resp.structured_json if resp.status == "COMPLETED" and isinstance(resp.structured_json, dict) else None
    json_valid = parsed is not None
    findings = parsed.get("findings", []) if (parsed and isinstance(parsed.get("findings"), list)) else []
    unknowns = parsed.get("unknowns", []) if (parsed and isinstance(parsed.get("unknowns"), list)) else []

    scored = _score_structured_findings(
        findings=findings,
        unknowns=unknowns,
        valid_artifact_ids=valid_artifact_ids,
        expected_indicators=expected_indicators,
        negative_distractors=negative_distractors,
        expected_missing_domains=[],
    )

    return {
        "provider": provider,
        "status": resp.status,
        "model_name": resp.model_name,
        "runtime_version": resp.runtime_version,
        "latency_ms": resp.latency_ms or elapsed_ms,
        "json_valid": json_valid,
        **scored,
        "provenance": resp.provenance,
        "raw_text": resp.raw_text,
        "failure_details": resp.failure_details,
    }


def _prepare_scenario_artifacts(work_root: Path) -> list[dict[str, Any]]:
    """Extract SCN-01..SCN-03 once into normalized artifacts + RAG index for identical inputs."""
    from app.core.config import get_settings
    from app.core.rbac import Role
    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.session import SessionLocal, engine
    from app.models.entities import Case, NormalizedArtifactRecord, Organization, ScenarioType, User
    from app.services.custody_service import authorize_evidence, register_evidence_stream, verify_evidence_integrity
    from app.services.extraction_service import run_case_extraction
    from app.services.rag_service import ChromaVectorStore, index_case_into_rag
    from sqlalchemy import select

    work_root.mkdir(parents=True, exist_ok=True)
    settings = get_settings()
    settings.evidence_storage_root = work_root / "evidence_vault"
    settings.reports_storage_root = work_root / "reports_vault"
    settings.chroma_persist_dir = work_root / "chroma_vault"

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    prepared: list[dict[str, Any]] = []
    try:
        org = Organization(id=str(uuid.uuid4()), name="NMI Arch Lab", slug="nmi-arch-lab")
        db.add(org)
        db.flush()
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="nmi@eval.local",
            full_name="NMI Evaluator",
            role=Role.LEAD_INVESTIGATOR,
            password_hash=hash_password("EvalPass!123"),
        )
        db.add(lead)
        db.flush()

        scenarios = [
            ("phishing_sample", ScenarioType.PHISHING, "NMI-SCN-01"),
            ("ransomware_sample", ScenarioType.RANSOMWARE, "NMI-SCN-02"),
            ("unauthorized_access_sample", ScenarioType.UNAUTHORIZED_ACCESS, "NMI-SCN-03"),
        ]
        store = ChromaVectorStore(persist_dir=settings.chroma_persist_dir)

        for folder, stype, cnum in scenarios:
            ds_dir = ROOT / "datasets" / folder
            ev_dir = ds_dir / "evidence"
            gt = json.loads((ds_dir / "ground_truth" / "expected.json").read_text(encoding="utf-8"))

            case = Case(
                id=str(uuid.uuid4()),
                organization_id=org.id,
                case_number=cnum,
                title=f"NMI Benchmark: {folder}",
                scenario_type=stype,
                created_by_id=lead.id,
            )
            db.add(case)
            db.flush()

            ev_ids: list[str] = []
            for fpath in sorted(ev_dir.iterdir()):
                if not fpath.is_file():
                    continue
                with open(fpath, "rb") as stream:
                    item = register_evidence_stream(
                        db, case=case, actor=lead, filename=fpath.name, stream=stream, source_kind="nmi_benchmark"
                    )
                verify_evidence_integrity(db, evidence=item, actor=lead)
                authorize_evidence(
                    db,
                    evidence=item,
                    actor=lead,
                    examination_authorized=True,
                    remote_transfer_authorized=True,
                    notes="NMI controlled benchmark authorization",
                )
                ev_ids.append(item.id)

            run_case_extraction(db, case=case, actor=lead)
            index_case_into_rag(db, case=case)
            rag_hits = store.query_case(
                organization_id=org.id,
                case_id=case.id,
                query_text=" ".join(gt.get("expected_indicators", [])) or folder,
                top_k=8,
            )

            rows = list(
                db.execute(select(NormalizedArtifactRecord).where(NormalizedArtifactRecord.case_id == case.id))
                .scalars()
                .all()
            )
            artifacts = [
                {
                    "id": str(r.id),
                    "evidence_id": str(r.evidence_id),
                    "artifact_domain": r.artifact_domain,
                    "artifact_type": r.artifact_type,
                    "event_timestamp": r.event_timestamp.isoformat() if r.event_timestamp else None,
                    "summary": r.summary,
                    "payload": r.payload,
                }
                for r in rows
            ]
            prepared.append(
                {
                    "scenario": folder,
                    "case_id": case.id,
                    "organization_id": org.id,
                    "evidence_ids": ev_ids,
                    "artifacts": artifacts,
                    "rag_hits": rag_hits,
                    "ground_truth": gt,
                }
            )
    finally:
        db.close()
    return prepared


def _format_artifacts_for_prompt(artifacts: list[dict[str, Any]]) -> str:
    compact = [
        {
            "artifact_id": a["id"],
            "evidence_id": a["evidence_id"],
            "domain": a["artifact_domain"],
            "type": a["artifact_type"],
            "timestamp": a["event_timestamp"],
            "summary": a["summary"],
            "payload": a["payload"],
        }
        for a in artifacts
    ]
    return json.dumps(compact, ensure_ascii=False, default=str)


def run_architecture_comparison(
    *,
    work_root: Path,
    provider: str,
    trials: int,
    remote_authorized: bool,
) -> dict[str, Any]:
    """Experiment 1: Controlled 3-architecture comparison under identical model & artifacts."""
    from app.services.inference_gateway import InferenceGateway
    from workers.app.agents import FIVE_FORENSIC_AGENTS

    scenarios = _prepare_scenario_artifacts(work_root)
    gateway = InferenceGateway()
    all_runs: list[dict[str, Any]] = []

    schema_instruction = (
        'Return ONLY strict JSON matching: '
        '{"findings": [{"summary": "exact indicator/observation", "artifact_ids": ["exact_uuid"]}], '
        '"unknowns": ["missing domain or insufficient telemetry note"]}. '
        "Preserve exact IPs, domains, emails, filenames, and event IDs in findings. "
        "Explicitly list any missing forensic domains (disk, memory, network, logs, registry, email) in unknowns."
    )

    for scen in scenarios:
        gt = scen["ground_truth"]
        artifacts = scen["artifacts"]
        valid_ids = {a["id"] for a in artifacts}
        ev_ver_hash = hashlib.sha256(
            json.dumps({"evidence": sorted(scen["evidence_ids"]), "artifacts": sorted(valid_ids)}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        expected_inds = gt.get("expected_indicators", [])
        neg_inds = gt.get("negative_distractors", [])
        out_of_scope_domains = [
            a.replace("_agent", "") for a in gt.get("out_of_scope_agents", [])
        ]

        for trial in range(1, trials + 1):
            # 1. Single-Agent RAG
            t0 = time.perf_counter()
            rag_context = json.dumps(scen["rag_hits"], ensure_ascii=False, default=str)
            sa_sys = f"You are a single-agent forensic analyst with RAG retrieval. {schema_instruction}"
            sa_usr = (
                f"Scenario: {scen['scenario']}\n"
                f"Retrieved RAG context:\n{rag_context}\n\n"
                f"All extracted artifacts:\n{_format_artifacts_for_prompt(artifacts)}"
            )
            sa_resp = gateway.invoke(
                provider_name=provider,
                agent_name="single_agent_rag",
                adapter_name="base_cybersecurity",
                system_prompt=sa_sys,
                user_prompt=sa_usr,
                evidence_ids=scen["evidence_ids"],
                remote_transfer_authorized=remote_authorized,
            )
            sa_lat = round((time.perf_counter() - t0) * 1000.0, 2)
            all_runs.append(
                _finalize_arch_run(
                    architecture="single_agent_rag",
                    scenario=scen["scenario"],
                    trial=trial,
                    responses=[sa_resp],
                    agent_labels=["single_agent_rag"],
                    latency_ms=sa_lat,
                    valid_ids=valid_ids,
                    expected_inds=expected_inds,
                    neg_inds=neg_inds,
                    expected_missing_domains=out_of_scope_domains,
                    evidence_version_hash=ev_ver_hash,
                )
            )

            # 2. Flat Multi-Agent (5 domain agents invoked directly; no supervisor, no governance filtering)
            t0 = time.perf_counter()
            flat_resps = []
            flat_labels = []
            for spec in FIVE_FORENSIC_AGENTS.values():
                scoped = [a for a in artifacts if a["artifact_domain"] in spec.domain_scopes]
                fm_sys = f"{spec.system_prompt} {schema_instruction}"
                fm_usr = (
                    f"Scenario: {scen['scenario']}\n"
                    f"Domain scope: {spec.domain_scopes}\n"
                    f"Artifacts ({len(scoped)}):\n{_format_artifacts_for_prompt(scoped)}"
                )
                flat_labels.append(spec.agent_name)
                flat_resps.append(
                    gateway.invoke(
                        provider_name=provider,
                        agent_name=f"flat_{spec.agent_name}",
                        adapter_name=spec.adapter_name,
                        system_prompt=fm_sys,
                        user_prompt=fm_usr,
                        evidence_ids=scen["evidence_ids"],
                        remote_transfer_authorized=remote_authorized,
                    )
                )
            fm_lat = round((time.perf_counter() - t0) * 1000.0, 2)
            all_runs.append(
                _finalize_arch_run(
                    architecture="flat_multi_agent",
                    scenario=scen["scenario"],
                    trial=trial,
                    responses=flat_resps,
                    agent_labels=flat_labels,
                    latency_ms=fm_lat,
                    valid_ids=valid_ids,
                    expected_inds=expected_inds,
                    neg_inds=neg_inds,
                    expected_missing_domains=out_of_scope_domains,
                    evidence_version_hash=ev_ver_hash,
                )
            )

            # 3. H-MACFR (Hierarchical supervisor domain routing + abstain on empty scopes + governance gate)
            t0 = time.perf_counter()
            hm_resps = []
            hm_labels = []
            supervisor_unknowns: list[str] = []
            for spec in FIVE_FORENSIC_AGENTS.values():
                scoped = [a for a in artifacts if a["artifact_domain"] in spec.domain_scopes]
                if not scoped:
                    # Supervisor deterministically routes empty domain to NOT_IN_SCOPE / gap
                    for dom in spec.domain_scopes:
                        supervisor_unknowns.append(f"MISSING_{dom.upper()}_TELEMETRY: no {dom} artifacts present")
                    continue
                hm_sys = f"{spec.system_prompt} {schema_instruction}"
                hm_usr = (
                    f"Scenario: {scen['scenario']}\n"
                    f"Supervisor-assigned scope: {spec.domain_scopes}\n"
                    f"Artifacts ({len(scoped)}):\n{_format_artifacts_for_prompt(scoped)}"
                )
                hm_labels.append(spec.agent_name)
                hm_resps.append(
                    gateway.invoke(
                        provider_name=provider,
                        agent_name=spec.agent_name,
                        adapter_name=spec.adapter_name,
                        system_prompt=hm_sys,
                        user_prompt=hm_usr,
                        evidence_ids=scen["evidence_ids"],
                        remote_transfer_authorized=remote_authorized,
                    )
                )
            # Supervisor synthesis call over domain outputs + RAG context
            sup_sys = (
                "You are the Metacognitive Supervisor in H-MACFR. Synthesize ONLY verified domain findings "
                f"and cite exact artifact_ids. {schema_instruction}"
            )
            sup_findings_in = [
                r.structured_json.get("findings", [])
                for r in hm_resps
                if r.status == "COMPLETED" and isinstance(r.structured_json, dict)
            ]
            sup_usr = (
                f"Scenario: {scen['scenario']}\n"
                f"Domain agent findings:\n{json.dumps(sup_findings_in, default=str)}\n"
                f"RAG context:\n{rag_context}"
            )
            sup_resp = gateway.invoke(
                provider_name=provider,
                agent_name="supervisor_agent",
                adapter_name="base_cybersecurity",
                system_prompt=sup_sys,
                user_prompt=sup_usr,
                evidence_ids=scen["evidence_ids"],
                remote_transfer_authorized=remote_authorized,
            )
            hm_labels.append("supervisor_agent")
            hm_resps.append(sup_resp)
            hm_lat = round((time.perf_counter() - t0) * 1000.0, 2)
            all_runs.append(
                _finalize_arch_run(
                    architecture="hmacfr",
                    scenario=scen["scenario"],
                    trial=trial,
                    responses=hm_resps,
                    agent_labels=hm_labels,
                    latency_ms=hm_lat,
                    valid_ids=valid_ids,
                    expected_inds=expected_inds,
                    neg_inds=neg_inds,
                    expected_missing_domains=out_of_scope_domains,
                    extra_unknowns=supervisor_unknowns,
                    enforce_governance_filter=True,
                    evidence_version_hash=ev_ver_hash,
                )
            )

    summary = _aggregate_architecture_summary(all_runs)
    return {
        "provider": provider,
        "trials_per_scenario": trials,
        "scenarios": [s["scenario"] for s in scenarios],
        "summary_by_architecture": summary,
        "runs": all_runs,
    }


def _finalize_arch_run(
    *,
    architecture: str,
    scenario: str,
    trial: int,
    responses: list[Any],
    latency_ms: float,
    valid_ids: set[str],
    expected_inds: list[str],
    neg_inds: list[str],
    expected_missing_domains: list[str],
    agent_labels: list[str] | None = None,
    extra_unknowns: list[str] | None = None,
    enforce_governance_filter: bool = False,
    evidence_version_hash: str = "",
) -> dict[str, Any]:
    labels = agent_labels or [f"agent_{i}" for i in range(len(responses))]
    valid_call_count = sum(
        1 for r in responses if r.status == "COMPLETED" and isinstance(r.structured_json, dict)
    )
    all_completed = all(r.status == "COMPLETED" for r in responses)
    all_json_valid = valid_call_count == len(responses) and len(responses) > 0
    usable_output = valid_call_count > 0
    partial_failure = usable_output and not all_json_valid

    merged_findings: list[dict[str, Any]] = []
    merged_unknowns: list[str] = list(extra_unknowns or [])
    failed_agents: list[str] = []
    prompt_tokens = 0
    completion_tokens = 0
    total_tokens = 0
    total_retries = 0
    rate_limit_retries = 0
    truncation_retries = 0
    raw_outputs: list[dict[str, Any]] = []

    for label, r in zip(labels, responses):
        prov = r.provenance or {}
        prompt_tokens += int(prov.get("prompt_tokens") or 0)
        completion_tokens += int(prov.get("completion_tokens") or 0)
        total_tokens += int(prov.get("total_tokens") or 0)
        total_retries += int(prov.get("retries") or 0)
        rate_limit_retries += int(prov.get("rate_limit_retries") or 0)
        truncation_retries += int(prov.get("truncation_retries") or 0)
        call_valid = r.status == "COMPLETED" and isinstance(r.structured_json, dict)
        if not call_valid:
            failed_agents.append(label)
            merged_unknowns.append(f"PARTIAL_FAILURE_{label.upper()}: {r.failure_details or 'invalid_json'}")

        raw_outputs.append(
            {
                "agent": label,
                "status": r.status,
                "model_name": r.model_name,
                "latency_ms": r.latency_ms,
                "json_valid": call_valid,
                "raw_text": r.raw_text,
                "failure_details": r.failure_details,
                "provenance": prov,
            }
        )
        if call_valid:
            f_list = r.structured_json.get("findings")
            if isinstance(f_list, list):
                for item in f_list:
                    if isinstance(item, dict):
                        merged_findings.append(item)
            u_list = r.structured_json.get("unknowns")
            if isinstance(u_list, list):
                merged_unknowns.extend(str(u) for u in u_list)

    if enforce_governance_filter:
        governed_findings = []
        for f in merged_findings:
            cited = f.get("artifact_ids") or ([f.get("artifact_id")] if f.get("artifact_id") else [])
            if cited and all(str(cid) in valid_ids for cid in cited):
                governed_findings.append(f)
        merged_findings = governed_findings

    model_id = responses[0].model_name if responses else "unknown"
    scored = _score_structured_findings(
        findings=merged_findings,
        unknowns=merged_unknowns,
        valid_artifact_ids=valid_ids,
        expected_indicators=expected_inds,
        negative_distractors=neg_inds,
        expected_missing_domains=expected_missing_domains,
    )
    return {
        "architecture": architecture,
        "scenario": scenario,
        "trial": trial,
        "model_name": model_id,
        "evidence_version_hash": evidence_version_hash,
        "api_calls": len(responses),
        "valid_api_calls": valid_call_count,
        "all_completed": all_completed,
        "json_valid": all_json_valid,
        "usable_output": usable_output,
        "partial_failure": partial_failure,
        "failed_agents": failed_agents,
        "total_retries": total_retries,
        "rate_limit_retries": rate_limit_retries,
        "truncation_retries": truncation_retries,
        "latency_ms": latency_ms,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "estimated_cost_usd": _estimate_cost_usd(model_id, prompt_tokens, completion_tokens),
        **scored,
        "raw_outputs": raw_outputs,
    }


def _aggregate_architecture_summary(runs: list[dict[str, Any]]) -> dict[str, Any]:
    by_arch: dict[str, list[dict[str, Any]]] = {}
    for r in runs:
        by_arch.setdefault(r["architecture"], []).append(r)

    summary: dict[str, Any] = {}
    for arch, arch_runs in by_arch.items():
        valid_runs = [r for r in arch_runs if r["json_valid"]]
        usable_runs = [r for r in arch_runs if r.get("usable_output", r["json_valid"])]
        partial_runs = [r for r in arch_runs if r.get("partial_failure", False)]
        failed_runs = [r for r in arch_runs if not r["json_valid"]]
        total_calls = sum(int(r.get("api_calls", 1)) for r in arch_runs)
        total_retries = sum(int(r.get("total_retries", 0)) for r in arch_runs)
        rate_retries = sum(int(r.get("rate_limit_retries", 0)) for r in arch_runs)
        trunc_retries = sum(int(r.get("truncation_retries", 0)) for r in arch_runs)
        summary[arch] = {
            "total_runs": len(arch_runs),
            "end_to_end_complete_runs": len(valid_runs),
            "usable_output_runs": len(usable_runs),
            "partial_failure_runs": len(partial_runs),
            "failed_or_unparsed_runs": len(failed_runs),
            "end_to_end_completion_rate": round(len(valid_runs) / len(arch_runs), 4) if arch_runs else 0.0,
            "usable_output_rate": round(len(usable_runs) / len(arch_runs), 4) if arch_runs else 0.0,
            "json_validity_rate": round(len(valid_runs) / len(arch_runs), 4) if arch_runs else 0.0,
            "precision_strict": _mean_ci95([r["precision"] for r in valid_runs]),
            "recall_strict": _mean_ci95([r["recall"] for r in valid_runs]),
            "f1_strict": _mean_ci95([r["f1"] for r in valid_runs]),
            "f1_unconditional_all_runs": _mean_ci95([r["f1"] if r["json_valid"] else 0.0 for r in arch_runs]),
            "recall_unconditional_all_runs": _mean_ci95([r["recall"] if r["json_valid"] else 0.0 for r in arch_runs]),
            "gamma_ref_strict": _mean_ci95([r["gamma_ref"] for r in valid_runs]),
            "gamma_unsup_strict": _mean_ci95([r["gamma_unsup"] for r in valid_runs]),
            "abstention_accuracy_strict": _mean_ci95([r["abstention_accuracy"] for r in valid_runs]),
            "latency_ms": _latency_stats([r["latency_ms"] for r in arch_runs]),
            "total_tokens": _mean_ci95([float(r["total_tokens"]) for r in arch_runs]),
            "total_api_calls": total_calls,
            "total_retries": total_retries,
            "rate_limit_retries": rate_retries,
            "truncation_retries": trunc_retries,
            "retry_frequency_per_call": round(total_retries / total_calls, 4) if total_calls else 0.0,
            "estimated_cost_usd_total": round(sum(r["estimated_cost_usd"] for r in arch_runs), 6),
        }
    return summary


def run_robustness_suite(work_root: Path) -> dict[str, Any]:
    """Experiment 5: Controlled robustness & abstention tests on edge/adversarial cases."""
    from app.core.config import get_settings
    from app.core.rbac import Role
    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.session import SessionLocal, engine
    from app.models.entities import Case, Organization, ScenarioType, User
    from app.services.correlation_service import compute_case_correlations
    from app.services.custody_service import authorize_evidence, register_evidence_stream, verify_evidence_integrity
    from app.services.extraction_service import run_case_extraction
    from app.services.sis_service import approve_sis_version, build_new_sis_version

    work_root.mkdir(parents=True, exist_ok=True)
    settings = get_settings()
    settings.evidence_storage_root = work_root / "evidence_vault"
    settings.reports_storage_root = work_root / "reports_vault"
    settings.chroma_persist_dir = work_root / "chroma_vault"

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    suite_results: dict[str, Any] = {}
    try:
        org = Organization(id=str(uuid.uuid4()), name="Robustness Lab", slug="robust-lab")
        db.add(org)
        db.flush()
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="robust@eval.local",
            full_name="Robustness Evaluator",
            role=Role.LEAD_INVESTIGATOR,
            password_hash=hash_password("EvalPass!123"),
        )
        db.add(lead)
        db.flush()

        case_empty = Case(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            case_number="ROBUST-EMPTY-01",
            title="Insufficient Evidence Stress Test",
            scenario_type=ScenarioType.UNIDENTIFIED,
            created_by_id=lead.id,
        )
        db.add(case_empty)
        db.flush()
        corrupt_path = work_root / "corrupt_disk.raw"
        corrupt_path.write_bytes(b"\x00" * 64)
        with open(corrupt_path, "rb") as stream:
            ev = register_evidence_stream(
                db, case=case_empty, actor=lead, filename="corrupt_disk.raw", stream=stream, source_kind="stress_test"
            )
        verify_evidence_integrity(db, evidence=ev, actor=lead)
        authorize_evidence(db, evidence=ev, actor=lead, examination_authorized=True, remote_transfer_authorized=False)
        _job, reports = run_case_extraction(db, case=case_empty, actor=lead)
        _cv, links = compute_case_correlations(db, case=case_empty, actor=lead)
        sis = build_new_sis_version(db, case=case_empty, actor=lead)
        suite_results["insufficient_or_corrupt_evidence"] = {
            "extraction_reports": [getattr(r, "status", str(r)) for r in reports],
            "correlations_fabricated": len(links),
            "evidence_gaps_reported": len(sis.state_payload.get("evidence_gaps", [])),
            "passed": len(links) == 0 and len(sis.state_payload.get("evidence_gaps", [])) > 0,
        }

        sis_hallucinated = build_new_sis_version(db, case=case_empty, actor=lead)
        sis_hallucinated.state_payload = {
            **sis_hallucinated.state_payload,
            "findings": [
                {"id": "fake-1", "summary": "Fabricated lateral movement", "artifact_ids": ["nonexistent-artifact-id"]}
            ],
        }
        db.flush()
        blocked = False
        try:
            approve_sis_version(db, sis=sis_hallucinated, actor=lead)
        except Exception as exc:
            detail_str = str(getattr(exc, "detail", exc))
            blocked = "GOVERNANCE_GATE_VIOLATION" in detail_str or getattr(exc, "status_code", None) == 409
        suite_results["hallucinated_reference_blocking"] = {
            "blocked_by_governance": blocked,
            "passed": blocked,
        }
    finally:
        db.close()

    return suite_results


def run_deterministic_baseline_eval(work_root: Path) -> dict[str, Any]:
    from scripts.evaluate_scenarios import evaluate_all_scenarios

    return evaluate_all_scenarios(work_root)


def main() -> None:
    parser = argparse.ArgumentParser(description="NMI Research Benchmark Harness for H-MACFR")
    parser.add_argument(
        "--mode",
        choices=["baselines", "architectures", "models", "robustness", "all"],
        default="all",
        help="Which experimental suite to execute.",
    )
    parser.add_argument(
        "--providers",
        nargs="+",
        default=["google_ai_studio"],
        help="Providers for model/architecture comparison (e.g. google_ai_studio nvidia_nim groq).",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=3,
        help="Repeated trials per scenario in --mode architectures.",
    )
    parser.add_argument(
        "--remote-authorized",
        action="store_true",
        help="Explicitly authorize remote API transfer for external provider benchmarks.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "reports" / "nmi_benchmark_results.json",
        help="Output JSON path.",
    )
    args = parser.parse_args()

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
    }

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work_root = Path(tmp)
        if args.mode in ("baselines", "all"):
            payload["deterministic_baseline"] = run_deterministic_baseline_eval(work_root / "det")
        if args.mode in ("architectures", "all"):
            payload["architecture_comparison"] = run_architecture_comparison(
                work_root=work_root / "arch",
                provider=args.providers[0],
                trials=args.trials,
                remote_authorized=args.remote_authorized,
            )
        if args.mode in ("robustness", "all"):
            payload["robustness_suite"] = run_robustness_suite(work_root / "rob")
        if args.mode in ("models", "all"):
            sample_ids = {"art-eml-001", "art-pcap-002", "art-lnk-003"}
            sys_prompt = (
                "You are a digital forensic analysis agent. Analyze ONLY the supplied artifacts. "
                'Return strict JSON: {"findings": [{"summary": str, "artifact_ids": [str]}], '
                '"unknowns": [str]}.'
            )
            usr_prompt = (
                "Artifacts:\n"
                "- art-eml-001 (email): sender=attacker@evil-phish.example, url=http://c2-drop.example/payload.exe\n"
                "- art-pcap-002 (network): dns_query=c2-drop.example -> 198.51.100.42\n"
                "- art-lnk-003 (disk): target=C:\\Users\\Beth\\Downloads\\payload.exe\n"
                "Identify attack indicators and cite exact artifact_ids."
            )
            payload["model_comparison"] = [
                _evaluate_model_on_prompt(
                    provider=prov,
                    system_prompt=sys_prompt,
                    user_prompt=usr_prompt,
                    valid_artifact_ids=sample_ids,
                    expected_indicators=["c2-drop.example", "198.51.100.42", "payload.exe"],
                    negative_distractors=["mimikatz.exe", "10.99.99.99"],
                    remote_authorized=args.remote_authorized,
                )
                for prov in args.providers
            ]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"Wrote NMI benchmark results to {args.output}")


if __name__ == "__main__":
    main()
