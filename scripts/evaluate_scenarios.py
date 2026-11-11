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

            # Evaluate strictly against isolated ground_truth/expected.json
            serialized = json.dumps(sis.state_payload, default=str).lower()
            expected_inds = gt.get("expected_indicators", [])
            matched_inds = [ind for ind in expected_inds if ind.lower() in serialized]
            indicator_recall = len(matched_inds) / max(len(expected_inds), 1)

            by_agent = {a.agent_name: a.status.value for a in agent_runs}
            out_scope_ok = all(by_agent.get(ag) == "NOT_IN_SCOPE" for ag in gt.get("out_of_scope_agents", []))

            # Check zero unsupported conclusions in deterministic facts & XAI claims
            claims = sis.xai_trace.get("claims", [])
            unsupported = [c for c in claims if not c.get("supporting_evidence_ids")]
            unsupported_rate = len(unsupported) / max(len(claims), 1)

            approved = approve_sis_version(db, sis=sis, actor=lead)
            snap = generate_immutable_report(db, case=case, sis=approved, actor=lead)

            results[folder] = {
                "case_number": cnum,
                "evidence_count": len(registered_ids),
                "extraction_status": ext_job.status.value,
                "artifact_count": ext_job.result_metadata.get("total_artifacts", 0),
                "correlation_count": len(links),
                "graph_nodes": graph["node_count"],
                "graph_edges": graph["edge_count"],
                "indicator_recall": round(indicator_recall, 4),
                "matched_indicators": matched_inds,
                "out_of_scope_honesty_passed": out_scope_ok,
                "unsupported_conclusion_rate": round(unsupported_rate, 4),
                "uncertainty_count": len(sis.state_payload.get("unknowns", [])),
                "approved_report_pdf_exists": Path(snap.pdf_path).exists(),
            }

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
