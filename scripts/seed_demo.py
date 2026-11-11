"""Seed an initial development organization, RBAC users, and a pre-reconstructed phishing demo case."""
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "forensic", ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from sqlalchemy import select  # noqa: E402
from app.core.rbac import Role  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.models.entities import (  # noqa: E402
    Case,
    CaseMembership,
    InferenceProviderName,
    Organization,
    ScenarioType,
    User,
)
from app.services.agent_orchestrator import run_supervisor_and_agents  # noqa: E402
from app.services.correlation_service import compute_case_correlations  # noqa: E402
from app.services.custody_service import authorize_evidence, register_evidence_stream  # noqa: E402
from app.services.extraction_service import run_case_extraction  # noqa: E402
from app.services.graph_service import build_investigation_graph  # noqa: E402
from app.services.rag_service import index_case_into_rag  # noqa: E402
from app.services.report_service import generate_immutable_report  # noqa: E402
from app.services.sis_service import build_new_sis_version  # noqa: E402


def main() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        org = db.execute(select(Organization).where(Organization.slug == "demo-forensics")).scalar_one_or_none()
        if not org:
            org = Organization(id=str(uuid.uuid4()), name="Demo Forensics Lab", slug="demo-forensics")
            db.add(org)
            db.flush()

        users = [
            ("lead@demo-forensics.local", "Dr. Helena Vance (Lead)", Role.LEAD_INVESTIGATOR, "ForensicLead!2026"),
            ("investigator@demo-forensics.local", "Marcus Cole (Investigator)", Role.INVESTIGATOR, "ForensicInv!2026"),
            ("reviewer@demo-forensics.local", "Nadia Chen (Reviewer)", Role.REVIEWER, "ForensicRev!2026"),
            ("auditor@demo-forensics.local", "Owen Blake (Auditor)", Role.CASE_AUDITOR, "ForensicAud!2026"),
        ]
        seeded_users: dict[str, User] = {}
        for email, full_name, role, pw in users:
            existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
            if not existing:
                existing = User(
                    id=str(uuid.uuid4()),
                    organization_id=org.id,
                    email=email,
                    full_name=full_name,
                    role=role,
                    password_hash=hash_password(pw),
                )
                db.add(existing)
                db.flush()
            seeded_users[email] = existing

        lead = seeded_users["lead@demo-forensics.local"]
        demo_case = db.execute(
            select(Case).where(Case.organization_id == org.id, Case.case_number == "CASE-DEMO-PHISH-001")
        ).scalar_one_or_none()

        if not demo_case:
            demo_case = Case(
                id=str(uuid.uuid4()),
                organization_id=org.id,
                case_number="CASE-DEMO-PHISH-001",
                title="Enterprise Payroll Phishing & Payload Delivery",
                description=(
                    "Reconstruct initial spear-phishing email headers, authentication failures, malicious URL DNS/HTTP "
                    "traffic, and host execution indicators from preserved multi-domain evidence."
                ),
                scenario_type=ScenarioType.PHISHING,
                status="OPEN",
                selected_inference_provider=InferenceProviderName.LOCAL_GPU,
                created_by_id=lead.id,
            )
            db.add(demo_case)
            db.flush()

            for usr in seeded_users.values():
                db.add(
                    CaseMembership(
                        id=str(uuid.uuid4()),
                        case_id=demo_case.id,
                        user_id=usr.id,
                        scope="investigator",
                        can_export_reports=(usr.role != Role.CASE_AUDITOR),
                        can_challenge=(usr.role != Role.CASE_AUDITOR),
                        granted_by_id=lead.id,
                    )
                )

            evidence_dir = ROOT / "datasets" / "phishing_sample" / "evidence"
            if evidence_dir.exists():
                for fp in sorted(evidence_dir.iterdir()):
                    if fp.is_file():
                        with open(fp, "rb") as handle:
                            ev = register_evidence_stream(
                                db,
                                case=demo_case,
                                actor=lead,
                                filename=fp.name,
                                stream=handle,
                                source_kind="demo_seed",
                                original_source_path=str(fp),
                            )
                        authorize_evidence(
                            db,
                            evidence=ev,
                            actor=lead,
                            examination_authorized=True,
                            remote_transfer_authorized=False,
                            notes="Authorized local deterministic forensic examination (demo seed).",
                        )

                run_case_extraction(db, case=demo_case, actor=lead)
                run_supervisor_and_agents(db, case=demo_case, actor=lead, provider="local_gpu")
                compute_case_correlations(db, case=demo_case, actor=lead)
                build_investigation_graph(db, case=demo_case)
                index_case_into_rag(db, case=demo_case)
                sis = build_new_sis_version(
                    db,
                    case=demo_case,
                    actor=lead,
                    change_summary="Initial deterministic H-MACFR phishing reconstruction (demo seed)",
                )
                generate_immutable_report(db, case=demo_case, sis=sis, actor=lead)

        db.commit()
        print("Seeded Demo Forensics Lab, 4 RBAC accounts, and CASE-DEMO-PHISH-001.")
    finally:
        db.close()


if __name__ == "__main__":
    main()

