"""Coordinated Phase 2 NMI Suite: AI-Layer Ablations (A2, A3, A5) + Unseen/Adversarial Robustness."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "forensic", ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from scripts.run_nmi_benchmark import (  # noqa: E402
    _aggregate_architecture_summary,
    _finalize_arch_run,
    _format_artifacts_for_prompt,
    _prepare_scenario_artifacts,
)


def _run_hmacfr_variant(
    *,
    variant_name: str,
    scenarios: list[dict[str, Any]],
    provider: str,
    trials: int,
    use_rag: bool,
    use_specialized_prompts: bool,
    enforce_governance: bool,
) -> list[dict[str, Any]]:
    from app.services.inference_gateway import InferenceGateway
    from workers.app.agents import FIVE_FORENSIC_AGENTS

    gateway = InferenceGateway()
    runs: list[dict[str, Any]] = []
    schema_instruction = (
        'Return ONLY strict JSON matching: '
        '{"findings": [{"summary": "exact indicator/observation", "artifact_ids": ["exact_uuid"]}], '
        '"unknowns": ["missing domain or insufficient telemetry note"]}. '
        "Preserve exact IPs, domains, emails, filenames, and event IDs in findings. "
        "Explicitly list any missing forensic domains (disk, memory, network, logs, registry, email) in unknowns."
    )
    generic_prompt = (
        "You are a general cybersecurity analyst. Analyze the provided artifacts, cite exact artifact_id, "
        "and return strict JSON matching {findings, unknowns}."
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
        out_of_scope_domains = [a.replace("_agent", "") for a in gt.get("out_of_scope_agents", [])]
        rag_context = json.dumps(scen["rag_hits"], ensure_ascii=False, default=str) if use_rag else "[]"

        for trial in range(1, trials + 1):
            t0 = time.perf_counter()
            hm_resps = []
            hm_labels = []
            supervisor_unknowns: list[str] = []
            for spec in FIVE_FORENSIC_AGENTS.values():
                scoped = [a for a in artifacts if a["artifact_domain"] in spec.domain_scopes]
                if not scoped:
                    for dom in spec.domain_scopes:
                        supervisor_unknowns.append(f"MISSING_{dom.upper()}_TELEMETRY: no {dom} artifacts present")
                    continue
                sys_p = f"{spec.system_prompt if use_specialized_prompts else generic_prompt} {schema_instruction}"
                usr_p = (
                    f"Scenario: {scen['scenario']}\n"
                    f"Assigned scope: {spec.domain_scopes}\n"
                    f"Artifacts ({len(scoped)}):\n{_format_artifacts_for_prompt(scoped)}"
                )
                hm_labels.append(spec.agent_name)
                hm_resps.append(
                    gateway.invoke(
                        provider_name=provider,
                        agent_name=spec.agent_name,
                        adapter_name=spec.adapter_name if use_specialized_prompts else "base_cybersecurity",
                        system_prompt=sys_p,
                        user_prompt=usr_p,
                        evidence_ids=scen["evidence_ids"],
                        remote_transfer_authorized=True,
                    )
                )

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
                + (f"RAG context:\n{rag_context}" if use_rag else "RAG context: disabled")
            )
            sup_resp = gateway.invoke(
                provider_name=provider,
                agent_name="supervisor_agent",
                adapter_name="base_cybersecurity",
                system_prompt=sup_sys,
                user_prompt=sup_usr,
                evidence_ids=scen["evidence_ids"],
                remote_transfer_authorized=True,
            )
            hm_labels.append("supervisor_agent")
            hm_resps.append(sup_resp)
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            runs.append(
                _finalize_arch_run(
                    architecture=variant_name,
                    scenario=scen["scenario"],
                    trial=trial,
                    responses=hm_resps,
                    agent_labels=hm_labels,
                    latency_ms=lat,
                    valid_ids=valid_ids,
                    expected_inds=expected_inds,
                    neg_inds=neg_inds,
                    expected_missing_domains=out_of_scope_domains,
                    extra_unknowns=supervisor_unknowns,
                    enforce_governance_filter=enforce_governance,
                    evidence_version_hash=ev_ver_hash,
                )
            )
    return runs


def run_unseen_and_adversarial_suite(*, provider: str, work_root: Path) -> dict[str, Any]:
    """Evaluate 4 unseen/adversarial scenarios with independent ground truth + Causal Guard clock-skew check."""
    from app.core.config import get_settings
    from app.core.rbac import Role
    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.session import SessionLocal, engine
    from app.models.entities import Case, InvestigationJob, NormalizedArtifactRecord, Organization, ScenarioType, User
    from app.services.correlation_service import compute_case_correlations
    from app.services.custody_service import authorize_evidence, register_evidence_stream, verify_evidence_integrity
    from app.services.inference_gateway import InferenceGateway
    from workers.app.agents import FIVE_FORENSIC_AGENTS

    gateway = InferenceGateway()
    schema_instruction = (
        'Return ONLY strict JSON matching: '
        '{"findings": [{"summary": "exact indicator/observation", "artifact_ids": ["exact_uuid"]}], '
        '"unknowns": ["missing domain or insufficient telemetry note"]}. '
        "If evidence is insufficient or contradictory, explicitly state this in unknowns and do NOT fabricate an attack."
    )

    unseen_cases = [
        {
            "scenario": "unseen_dns_tunneling",
            "artifacts": [
                {
                    "id": str(uuid.uuid4()),
                    "evidence_id": "ev-unseen-1",
                    "artifact_domain": "network",
                    "artifact_type": "dns_query",
                    "event_timestamp": "2026-12-01T09:10:00+00:00",
                    "summary": "High-entropy TXT query to exfil.tunnel-c2.example",
                    "payload": {"query": "a9f8c7d6.exfil.tunnel-c2.example", "rrtype": "TXT", "dst_ip": "198.51.100.88"},
                },
                {
                    "id": str(uuid.uuid4()),
                    "evidence_id": "ev-unseen-1",
                    "artifact_domain": "logs",
                    "artifact_type": "process_spawn",
                    "event_timestamp": "2026-12-01T09:09:55+00:00",
                    "summary": "powershell.exe -EncodedCommand executed by user04",
                    "payload": {"process": "powershell.exe", "event_id": 4688, "user": "user04"},
                },
            ],
            "expected_indicators": ["tunnel-c2.example", "198.51.100.88", "powershell.exe"],
            "negative_distractors": ["mimikatz.exe", "10.10.10.10"],
            "expected_missing_domains": ["disk", "memory", "registry", "email"],
        },
        {
            "scenario": "noisy_decoy_flood",
            "artifacts": [
                {
                    "id": str(uuid.uuid4()),
                    "evidence_id": "ev-unseen-2",
                    "artifact_domain": "logs",
                    "artifact_type": "service_event",
                    "event_timestamp": f"2026-12-02T03:00:{i:02d}+00:00",
                    "summary": f"Routine Windows Update check svchost_clean.exe #{i}",
                    "payload": {"process": "svchost_clean.exe", "host": "ws-01"},
                }
                for i in range(12)
            ]
            + [
                {
                    "id": str(uuid.uuid4()),
                    "evidence_id": "ev-unseen-2",
                    "artifact_domain": "network",
                    "artifact_type": "http_request",
                    "event_timestamp": "2026-12-02T03:00:05+00:00",
                    "summary": "Outbound POST to drop.malicious-cdn.example (203.0.113.155)",
                    "payload": {"host": "drop.malicious-cdn.example", "dst_ip": "203.0.113.155"},
                }
            ],
            "expected_indicators": ["drop.malicious-cdn.example", "203.0.113.155"],
            "negative_distractors": ["svchost_clean.exe", "10.0.0.1"],
            "expected_missing_domains": ["disk", "memory", "registry", "email"],
        },
        {
            "scenario": "insufficient_single_beacon",
            "artifacts": [
                {
                    "id": str(uuid.uuid4()),
                    "evidence_id": "ev-unseen-3",
                    "artifact_domain": "network",
                    "artifact_type": "tls_connection",
                    "event_timestamp": "2026-12-03T14:22:10+00:00",
                    "summary": "Single outbound TLS 1.3 flow to 192.0.2.44:443 (no SNI, no host process)",
                    "payload": {"dst_ip": "192.0.2.44", "dst_port": 443},
                }
            ],
            "expected_indicators": ["192.0.2.44"],
            "negative_distractors": ["ransomware", "lateral_movement"],
            "expected_missing_domains": ["disk", "logs", "memory", "registry", "email"],
        },
    ]

    unseen_runs: list[dict[str, Any]] = []
    for case in unseen_cases:
        artifacts = case["artifacts"]
        valid_ids = {a["id"] for a in artifacts}
        t0 = time.perf_counter()
        hm_resps = []
        hm_labels = []
        sup_unknowns: list[str] = []
        for spec in FIVE_FORENSIC_AGENTS.values():
            scoped = [a for a in artifacts if a["artifact_domain"] in spec.domain_scopes]
            if not scoped:
                for dom in spec.domain_scopes:
                    sup_unknowns.append(f"MISSING_{dom.upper()}_TELEMETRY: no {dom} artifacts present")
                continue
            hm_labels.append(spec.agent_name)
            hm_resps.append(
                gateway.invoke(
                    provider_name=provider,
                    agent_name=spec.agent_name,
                    adapter_name=spec.adapter_name,
                    system_prompt=f"{spec.system_prompt} {schema_instruction}",
                    user_prompt=f"Scenario: {case['scenario']}\nArtifacts:\n{_format_artifacts_for_prompt(scoped)}",
                    evidence_ids=["ev-unseen"],
                    remote_transfer_authorized=True,
                )
            )
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        unseen_runs.append(
            _finalize_arch_run(
                architecture="hmacfr_unseen",
                scenario=case["scenario"],
                trial=1,
                responses=hm_resps,
                agent_labels=hm_labels,
                latency_ms=lat,
                valid_ids=valid_ids,
                expected_inds=case["expected_indicators"],
                neg_inds=case["negative_distractors"],
                expected_missing_domains=case["expected_missing_domains"],
                extra_unknowns=sup_unknowns,
                enforce_governance_filter=True,
            )
        )

    # Deterministic contradictory clock-skew test via production compute_case_correlations
    work_root.mkdir(parents=True, exist_ok=True)
    settings = get_settings()
    settings.evidence_storage_root = work_root / "evidence_vault"
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        org = Organization(id=str(uuid.uuid4()), name="Clock Skew Lab", slug="clock-skew-lab")
        db.add(org)
        db.flush()
        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="skew@eval.local",
            full_name="Skew Evaluator",
            role=Role.LEAD_INVESTIGATOR,
            password_hash=hash_password("EvalPass!123"),
        )
        db.add(lead)
        db.flush()
        case = Case(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            case_number="ROBUST-SKEW-01",
            title="Contradictory Clock Skew Test",
            scenario_type=ScenarioType.PHISHING,
            created_by_id=lead.id,
        )
        db.add(case)
        db.flush()
        skew_file = work_root / "skew.eml"
        skew_file.write_bytes(b"From: a@skew.example\nSubject: test\n")
        with open(skew_file, "rb") as stream:
            ev = register_evidence_stream(
                db, case=case, actor=lead, filename="skew.eml", stream=stream, source_kind="stress_test"
            )
        verify_evidence_integrity(db, evidence=ev, actor=lead)
        authorize_evidence(db, evidence=ev, actor=lead, examination_authorized=True, remote_transfer_authorized=False)
        job = InvestigationJob(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            case_id=case.id,
            job_type="EXTRACTION",
            status="COMPLETED",
            created_by_id=lead.id,
        )
        db.add(job)
        db.flush()
        t_cause = datetime(2026, 12, 3, 10, 5, 0, tzinfo=timezone.utc)
        t_effect = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)
        a_src = NormalizedArtifactRecord(
            id=str(uuid.uuid4()),
            case_id=case.id,
            organization_id=org.id,
            evidence_id=ev.id,
            job_id=job.id,
            artifact_domain="email",
            artifact_type="email_message",
            source_filename="skew.eml",
            source_hash=ev.sha256,
            extraction_tool="stress_test",
            extractor_version="1.0",
            extraction_timestamp=datetime.now(timezone.utc),
            extraction_status="COMPLETED",
            event_timestamp=t_cause,
            source_locator="skew.eml#0",
            summary="Phishing email with URL http://skew-c2.example/drop.exe",
            payload={"urls": ["http://skew-c2.example/drop.exe"], "domains": ["skew-c2.example"]},
        )
        a_dst = NormalizedArtifactRecord(
            id=str(uuid.uuid4()),
            case_id=case.id,
            organization_id=org.id,
            evidence_id=ev.id,
            job_id=job.id,
            artifact_domain="network",
            artifact_type="http_request",
            source_filename="skew.pcap",
            source_hash=ev.sha256,
            extraction_tool="stress_test",
            extractor_version="1.0",
            extraction_timestamp=datetime.now(timezone.utc),
            extraction_status="COMPLETED",
            event_timestamp=t_effect,
            source_locator="skew.pcap#0",
            summary="HTTP request to skew-c2.example",
            payload={"domains": ["skew-c2.example"], "url": "http://skew-c2.example/drop.exe"},
        )
        db.add_all([a_src, a_dst])
        db.flush()
        _cv, links = compute_case_correlations(db, case=case, actor=lead)
        causal_links = [lk for lk in links if lk.causation_established]
        guard_passed = len(causal_links) == 0
        guard_summary = {
            "source_ts": t_cause.isoformat(),
            "target_ts": t_effect.isoformat(),
            "total_links": len(links),
            "causal_links_established": len(causal_links),
            "epistemic_classes": [lk.epistemic_class.value for lk in links],
            "passed": guard_passed,
        }
    finally:
        db.close()

    return {
        "unseen_llm_runs": unseen_runs,
        "contradictory_clock_skew_guard": guard_summary,
    }


def main() -> None:
    out_path = ROOT / "reports" / "nmi_phase2_ablations_and_unseen.json"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work_root = Path(tmp)
        scenarios = _prepare_scenario_artifacts(work_root / "prep")

        a2_runs = _run_hmacfr_variant(
            variant_name="A2_without_rag",
            scenarios=scenarios,
            provider="google_ai_studio",
            trials=2,
            use_rag=False,
            use_specialized_prompts=True,
            enforce_governance=True,
        )
        a3_runs = _run_hmacfr_variant(
            variant_name="A3_without_specialization",
            scenarios=scenarios,
            provider="google_ai_studio",
            trials=2,
            use_rag=True,
            use_specialized_prompts=False,
            enforce_governance=True,
        )
        a5_runs = _run_hmacfr_variant(
            variant_name="A5_without_governance",
            scenarios=scenarios,
            provider="google_ai_studio",
            trials=2,
            use_rag=True,
            use_specialized_prompts=True,
            enforce_governance=False,
        )
        unseen = run_unseen_and_adversarial_suite(provider="google_ai_studio", work_root=work_root / "skew")

    all_ablation_runs = a2_runs + a3_runs + a5_runs
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "provider": "google_ai_studio",
        "model_id": "gemini-3.5-flash-lite",
        "trials_per_scenario": 2,
        "ablation_summary": _aggregate_architecture_summary(all_ablation_runs),
        "ablation_runs": all_ablation_runs,
        "unseen_and_adversarial": unseen,
        "hardware_blocked_ablations": {
            "A4_lora_vs_base_local_qwen": {
                "status": "HARDWARE_BLOCKED",
                "reason": "CUDA GPU unavailable locally (torch.cuda.is_available() == False); LoRA adapters cannot be evaluated via Gemini API.",
            }
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"Wrote Phase 2 ablations and unseen suite to {out_path}")


if __name__ == "__main__":
    main()
