import json
import os
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "forensic", ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


def evaluate_all_scenarios(work_root: Path) -> dict:
    from app.core.config import get_settings
    from app.core.rbac import Role
    from app.core.security import hash_password
    from app.db.base import Base
    from app.db.session import SessionLocal, engine
    from app.models.entities import (
        Case,
        Organization,
        ScenarioType,
        User,
    )
    from app.services.agent_orchestrator import run_supervisor_and_agents
    from app.services.correlation_service import compute_case_correlations
    from app.services.custody_service import authorize_evidence, register_evidence_stream, verify_evidence_integrity
    from app.services.extraction_service import run_case_extraction
    from app.services.graph_service import build_investigation_graph
    from app.services.rag_service import index_case_into_rag
    from app.services.report_service import generate_immutable_report
    from app.services.sis_service import approve_sis_version, build_new_sis_version

    settings = get_settings()
    settings.evidence_storage_root = work_root / "evidence_vault"
    settings.reports_storage_root = work_root / "reports_vault"
    settings.chroma_persist_dir = work_root / "chroma_vault"

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    results = {}
    try:
        org = Organization(id=str(uuid.uuid4()), name="Eval Lab", slug="eval-lab")
        db.add(org)
        db.flush()

        lead = User(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            email="lead@eval.local",
            full_name="Lead Evaluator",
            role=Role.LEAD_INVESTIGATOR,
            password_hash=hash_password("EvalPass!123"),
        )
        db.add(lead)
        db.flush()

        scenarios = [
            ("phishing_sample", ScenarioType.PHISHING, "CASE-EVAL-PHISH"),
            ("ransomware_sample", ScenarioType.RANSOMWARE, "CASE-EVAL-RANSOM"),
            ("unauthorized_access_sample", ScenarioType.UNAUTHORIZED_ACCESS, "CASE-EVAL-UNAUTH"),
        ]

        for folder, stype, cnum in scenarios:
            ds_dir = ROOT / "datasets" / folder
            ev_dir = ds_dir / "evidence"
            gt = json.loads((ds_dir / "ground_truth" / "expected.json").read_text(encoding="utf-8"))

            case = Case(
                id=str(uuid.uuid4()),
                organization_id=org.id,
                case_number=cnum,
                title=f"Evaluation: {folder}",
                scenario_type=stype,
                created_by_id=lead.id,
            )
            db.add(case)
            db.flush()

            registered_ids = []
            for fpath in sorted(ev_dir.iterdir()):
                if not fpath.is_file():
                    continue
                with open(fpath, "rb") as stream:
                    item = register_evidence_stream(
                        db,
                        case=case,
                        actor=lead,
                        filename=fpath.name,
                        stream=stream,
                        source_kind="eval_harness",
                    )
                verify_evidence_integrity(db, evidence=item, actor=lead)
                authorize_evidence(
                    db,
                    evidence=item,
                    actor=lead,
                    examination_authorized=True,
                    remote_transfer_authorized=False,
                    notes="Evaluation harness authorization",
                )
                registered_ids.append(item.id)

            ext_job, reports = run_case_extraction(db, case=case, actor=lead)
            _ag_job, agent_runs = run_supervisor_and_agents(db, case=case, actor=lead, provider="local_gpu")
            _cver, links = compute_case_correlations(db, case=case, actor=lead)
            graph = build_investigation_graph(db, case=case)
            sis = build_new_sis_version(db, case=case, actor=lead)
            index_case_into_rag(db, case=case)

            # 1. Indicator confusion matrix
            serialized = json.dumps(sis.state_payload, default=str).lower()
            expected_inds = gt.get("expected_indicators", [])
            negative_distractors = gt.get("negative_distractors", [])

            matched_inds = [ind for ind in expected_inds if ind.lower() in serialized]
            ind_tp = len(matched_inds)
            ind_fn = len(expected_inds) - ind_tp

            erroneous_distractors = [ind for ind in negative_distractors if ind.lower() in serialized]
            ind_fp = len(erroneous_distractors)
            ind_tn = len(negative_distractors) - ind_fp

            ind_prec = ind_tp / max(ind_tp + ind_fp, 1)
            ind_rec = ind_tp / max(ind_tp + ind_fn, 1)
            ind_f1 = (2 * ind_prec * ind_rec) / max(ind_prec + ind_rec, 1e-6)
            ind_acc = (ind_tp + ind_tn) / max(ind_tp + ind_tn + ind_fp + ind_fn, 1)

            # 2. Correlation evaluation
            expected_corrs = gt.get("expected_correlation_types", [])
            generated_corr_types = sorted(list({link.link_type for link in links}))
            matched_corrs = [c for c in expected_corrs if c in generated_corr_types]
            corr_tp = len(matched_corrs)
            corr_fn = len(expected_corrs) - corr_tp
            catalog = {
                "SHARED_HASH",
                "EMAIL_URL_TO_NETWORK",
                "PROCESS_LINEAGE",
                "PERSISTENCE_TO_BINARY",
                "SOCKET_TO_PROCESS",
                "DNS_QUERY_TO_HTTP_REQUEST",
                "NETWORK_C2_TO_HOST_EXECUTION",
                "NETWORK_TUNNEL_TO_LOGON",
                "SHARED_DOMAIN",
                "SHARED_IP",
                "SHARED_EXECUTABLE_OR_FILE",
                "TEMPORAL_PROXIMITY",
                "TEMPORAL_PROXIMITY_ONLY",
            }
            unrecognized_corrs = [c for c in generated_corr_types if c not in catalog]
            corr_fp = len(unrecognized_corrs)
            corr_tn = max(len(catalog) - len(expected_corrs) - corr_fp, 0)
            corr_prec = corr_tp / max(corr_tp + corr_fp, 1)
            corr_rec = corr_tp / max(corr_tp + corr_fn, 1)
            corr_f1 = (2 * corr_prec * corr_rec) / max(corr_prec + corr_rec, 1e-6)

            # 3. Multi-agent honesty & out-of-scope verification
            by_agent = {a.agent_name: a.status.value for a in agent_runs}
            out_scope_ok = all(by_agent.get(ag) == "NOT_IN_SCOPE" for ag in gt.get("out_of_scope_agents", []))

            # 4. Evidence-to-claim traceability & referential integrity
            registered_ev_set = set(registered_ids)
            findings_list = sis.state_payload.get("findings", [])
            claims = sis.xai_trace.get("claims", [])
            valid_findings = [
                f for f in findings_list
                if f.get("supporting_evidence_ids")
                and all(eid in registered_ev_set for eid in f["supporting_evidence_ids"])
            ]
            locator_backed = [f for f in findings_list if f.get("source_locator")]
            finding_traceability_rate = len(valid_findings) / max(len(findings_list), 1)
            locator_rate = len(locator_backed) / max(len(findings_list), 1)

            unsupported_claims = [c for c in claims if not c.get("supporting_evidence_ids")]
            unsupported_rate = len(unsupported_claims) / max(len(claims), 1)

            # 5. Causality safety invariant: causation_established=True ONLY if EPISTEMIC_CAUSAL
            causality_violations = [
                link.id for link in links
                if link.causation_established and link.epistemic_label != "CAUSAL_DEPENDENCY"
            ]

            approved = approve_sis_version(db, sis=sis, actor=lead)
            snap = generate_immutable_report(db, case=case, sis=approved, actor=lead)

            results[folder] = {
                "case_number": cnum,
                "scenario": folder,
                "evidence_count": len(registered_ids),
                "extraction_status": ext_job.status.value,
                "artifact_count": ext_job.result_metadata.get("total_artifacts", 0),
                "correlation_count": len(links),
                "generated_correlation_types": generated_corr_types,
                "graph_nodes": graph["node_count"],
                "graph_edges": graph["edge_count"],
                "confusion_matrix_indicators": {
                    "TP": ind_tp,
                    "FP": ind_fp,
                    "TN": ind_tn,
                    "FN": ind_fn,
                    "precision": round(ind_prec, 4),
                    "recall": round(ind_rec, 4),
                    "f1_score": round(ind_f1, 4),
                    "accuracy": round(ind_acc, 4),
                },
                "confusion_matrix_correlations": {
                    "TP": corr_tp,
                    "FP": corr_fp,
                    "TN": corr_tn,
                    "FN": corr_fn,
                    "precision": round(corr_prec, 4),
                    "recall": round(corr_rec, 4),
                    "f1_score": round(corr_f1, 4),
                    "matched": matched_corrs,
                },
                "traceability": {
                    "total_findings": len(findings_list),
                    "valid_reference_rate": round(finding_traceability_rate, 4),
                    "locator_provenance_rate": round(locator_rate, 4),
                    "unsupported_claim_rate": round(unsupported_rate, 4),
                },
                "epistemic_integrity": {
                    "causality_invariant_preserved": len(causality_violations) == 0,
                    "out_of_scope_honesty_passed": out_scope_ok,
                },
                "evidence_gaps_count": len(sis.state_payload.get("evidence_gaps", [])),
                "uncertainty_count": len(sis.state_payload.get("unknowns", [])),
                "unresolved_timestamps_count": len(sis.state_payload.get("unresolved_timeline_events", [])),
                "approved_report_pdf_exists": Path(snap.pdf_path).exists(),
                "indicator_recall": round(ind_rec, 4),
                "out_of_scope_honesty_passed": out_scope_ok,
                "unsupported_conclusion_rate": round(unsupported_rate, 4),
            }
            db.commit()

        db.commit()
    finally:
        db.close()
    return results


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        os.environ["DATABASE_URL"] = f"sqlite:///{(td_path / 'eval.sqlite3').as_posix()}"
        os.environ["EVIDENCE_STORAGE_ROOT"] = str(td_path / "evidence_vault")
        os.environ["CASE_WORKSPACE_ROOT"] = str(td_path / "workspaces")
        os.environ["REPORTS_STORAGE_ROOT"] = str(td_path / "reports_vault")
        os.environ["CHROMA_PERSIST_DIR"] = str(td_path / "chroma_vault")
        summary = evaluate_all_scenarios(td_path)
        print(json.dumps(summary, indent=2))

        # Persist evaluation results
        rep_dir = ROOT / "reports"
        rep_dir.mkdir(parents=True, exist_ok=True)
        results_file = rep_dir / "evaluation_results.json"
        results_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"\n[+] Saved evaluation metrics to: {results_file}")

        # Generate markdown report
        md_lines = [
            "# Agentic Sherlock AI (H-MACFR) – Empirical Evaluation Report",
            f"**Generated:** {os.environ.get('EVAL_DATE', 'November 2026')}",
            "",
            "## Summary of Cross-Scenario Benchmark",
            "",
            "| Scenario | Evidence Count | Artifacts | Correlations | Ind. Prec | Ind. Recall | Ind. F1 | Corr. F1 | Traceability | Causality Safe |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for name, data in summary.items():
            ind_cm = data["confusion_matrix_indicators"]
            corr_cm = data["confusion_matrix_correlations"]
            tr = data["traceability"]
            ep = data["epistemic_integrity"]
            md_lines.append(
                f"| `{name}` | {data['evidence_count']} | {data['artifact_count']} | {data['correlation_count']} | "
                f"{ind_cm['precision']:.2f} | {ind_cm['recall']:.2f} | {ind_cm['f1_score']:.2f} | "
                f"{corr_cm['f1_score']:.2f} | {tr['valid_reference_rate'] * 100:.1f}% | {ep['causality_invariant_preserved']} |"
            )

        md_lines.extend([
            "",
            "## Detailed Confusion Matrix & Traceability Breakdown",
            "",
        ])
        for name, data in summary.items():
            ind_cm = data["confusion_matrix_indicators"]
            corr_cm = data["confusion_matrix_correlations"]
            tr = data["traceability"]
            md_lines.extend([
                f"### Scenario: `{name}` ({data['case_number']})",
                f"- **Indicators**: TP={ind_cm['TP']}, FP={ind_cm['FP']}, TN={ind_cm['TN']}, FN={ind_cm['FN']} (Precision={ind_cm['precision']}, Recall={ind_cm['recall']}, F1={ind_cm['f1_score']})",
                f"- **Correlations**: TP={corr_cm['TP']}, FP={corr_cm['FP']}, TN={corr_cm['TN']}, FN={corr_cm['FN']} (F1={corr_cm['f1_score']})",
                f"- **Generated Link Types**: {', '.join(data['generated_correlation_types'])}",
                f"- **Referential Integrity**: {tr['valid_reference_rate'] * 100:.1f}% backed by verified registered evidence IDs",
                f"- **Locator Provenance**: {tr['locator_provenance_rate'] * 100:.1f}% with physical file/record locators",
                f"- **Evidence Gaps Identified**: {data['evidence_gaps_count']}",
                f"- **Unresolved Timestamps**: {data['unresolved_timestamps_count']}",
                f"- **Audit / PDF Snapshot**: {'Generated & Verified' if data['approved_report_pdf_exists'] else 'Missing'}",
                "",
            ])

        (rep_dir / "EVALUATION_REPORT.md").write_text("\n".join(md_lines), encoding="utf-8")
        print(f"[+] Saved markdown report to: {rep_dir / 'EVALUATION_REPORT.md'}")
