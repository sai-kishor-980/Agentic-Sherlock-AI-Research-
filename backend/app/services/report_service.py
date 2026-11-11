import hashlib
import json
from pathlib import Path
import uuid
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    Case,
    InvestigatorChallenge,
    ReportSnapshot,
    SISStatus,
    SISVersion,
    User,
)
from app.services.audit_service import record_audit_event


def generate_immutable_report(
    db: Session,
    *,
    case: Case,
    sis: SISVersion,
    actor: User,
) -> ReportSnapshot:
    """
    Generate immutable JSON and ReportLab PDF forensic reconstruction reports directly
    from an immutable SISVersion snapshot. Discloses explicitly when SIS is not APPROVED.
    """
    settings = get_settings()
    report_id = str(uuid.uuid4())
    out_dir = Path(settings.reports_storage_root) / case.id / f"sis_v{sis.version_number}_{report_id[:8]}"
    out_dir.mkdir(parents=True, exist_ok=True)

    is_approved = sis.status == SISStatus.APPROVED
    disclosure = (
        ""
        if is_approved
        else (
            f"UNREVIEWED DRAFT DISCLOSURE: Based on SIS v{sis.version_number} "
            f"(status={sis.status.value}). Not yet approved by a Lead Investigator or Reviewer."
        )
    )

    challenges = list(
        db.execute(
            select(InvestigatorChallenge).where(InvestigatorChallenge.case_id == case.id)
        )
        .scalars()
        .all()
    )

    report_payload = {
        "product": "Agentic Sherlock AI",
        "framework": "H-MACFR — Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework",
        "motto": "From Evidence to Explanation — AI-Assisted Digital Crime Reconstruction",
        "report_id": report_id,
        "case": sis.state_payload.get("case", {}),
        "sis_version_id": sis.id,
        "sis_version_number": sis.version_number,
        "sis_snapshot_hash": sis.snapshot_hash,
        "sis_status": sis.status.value,
        "is_approved_snapshot": is_approved,
        "unreviewed_disclosure": disclosure,
        "state": sis.state_payload,
        "xai_trace": sis.xai_trace,
        "challenges": [
            {
                "id": ch.id,
                "target_claim_id": ch.target_claim_id,
                "reason": ch.challenge_reason,
                "alternative_hypothesis": ch.alternative_hypothesis,
                "status": ch.status.value,
                "resolution_notes": ch.resolution_notes,
            }
            for ch in challenges
        ],
    }

    json_path = out_dir / f"{case.case_number}_SIS_v{sis.version_number}_report.json"
    json_bytes = json.dumps(report_payload, indent=2, default=str).encode("utf-8")
    json_path.write_bytes(json_bytes)
    report_hash = hashlib.sha256(json_bytes).hexdigest()

    pdf_path = out_dir / f"{case.case_number}_SIS_v{sis.version_number}_report.pdf"
    _render_reportlab_pdf(pdf_path=pdf_path, payload=report_payload, report_hash=report_hash)

    snap = ReportSnapshot(
        id=report_id,
        organization_id=case.organization_id,
        case_id=case.id,
        sis_version_id=sis.id,
        sis_version_number=sis.version_number,
        is_approved_snapshot=is_approved,
        unreviewed_disclosure=disclosure,
        report_format="json+pdf",
        report_hash=report_hash,
        json_path=str(json_path),
        pdf_path=str(pdf_path),
        generated_by_id=actor.id,
    )
    db.add(snap)
    record_audit_event(
        db,
        organization_id=case.organization_id,
        case_id=case.id,
        actor_id=actor.id,
        actor_role=actor.role.value,
        action="report.generate",
        resource_type="report_snapshot",
        resource_id=report_id,
        metadata={
            "sis_version_number": sis.version_number,
            "is_approved_snapshot": is_approved,
            "report_hash": report_hash,
        },
    )
    db.flush()
    return snap


def _render_reportlab_pdf(*, pdf_path: Path, payload: dict, report_hash: str) -> None:
    doc = SimpleDocTemplate(str(pdf_path), pagesize=A4, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("SherlockTitle", parent=styles["Title"], fontSize=18, textColor=colors.HexColor("#1E1B4B"))
    h2 = ParagraphStyle("SherlockH2", parent=styles["Heading2"], fontSize=12, spaceBefore=10, textColor=colors.HexColor("#312E81"))
    body = ParagraphStyle("SherlockBody", parent=styles["Normal"], fontSize=9, leading=13)
    warn = ParagraphStyle("SherlockWarn", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#991B1B"), backColor=colors.HexColor("#FEE2E2"), borderPadding=6)

    story = []
    case_meta = payload.get("case", {})
    story.append(Paragraph("Agentic Sherlock AI — Digital Forensic Reconstruction Report", title_style))
    story.append(Paragraph(escape(payload["framework"]), body))
    story.append(Paragraph(f"Case: <b>{escape(str(case_meta.get('case_number', '')))}</b> — {escape(str(case_meta.get('title', '')))}", body))
    story.append(Paragraph(f"Scenario: {escape(str(case_meta.get('scenario_type', '')))} | SIS v{payload['sis_version_number']} ({escape(payload['sis_status'])})", body))
    story.append(Paragraph(f"SIS Hash: {escape(payload['sis_snapshot_hash'])} | Report Hash: {escape(report_hash)}", body))
    story.append(Spacer(1, 8))

    if payload.get("unreviewed_disclosure"):
        story.append(Paragraph(escape(payload["unreviewed_disclosure"]), warn))
        story.append(Spacer(1, 8))

    # Evidence table
    story.append(Paragraph("1. Evidence Registry & Integrity Verification", h2))
    ev_rows = [["UID", "Filename", "Type", "Verified", "Auth Exam", "Auth Remote", "SHA-256 (prefix)"]]
    for ev in payload["state"].get("evidence_summary", []):
        ev_rows.append(
            [
                str(ev.get("evidence_uid", "")),
                str(ev.get("filename", ""))[:26],
                str(ev.get("evidence_type", "")),
                str(ev.get("integrity_verified", False)),
                str(ev.get("examination_authorized", False)),
                str(ev.get("remote_transfer_authorized", False)),
                str(ev.get("sha256", ""))[:16] + "...",
            ]
        )
    t = Table(ev_rows, hAlign="LEFT")
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E1B4B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ]
        )
    )
    story.append(t)

    # Agent Statuses
    story.append(Paragraph("2. H-MACFR Multi-Agent & Supervisor Execution Statuses", h2))
    ag_rows = [["Agent", "Status", "Provider", "Model", "Adapter"]]
    for ag in payload["state"].get("agent_executions", []):
        ag_rows.append(
            [
                str(ag.get("agent_name", "")),
                str(ag.get("status", "")),
                str(ag.get("provider", "")),
                str(ag.get("model_name") or "-"),
                str(ag.get("adapter_name") or "-"),
            ]
        )
    ag_tbl = Table(ag_rows, hAlign="LEFT")
    ag_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312E81")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ]
        )
    )
    story.append(ag_tbl)

    # Findings & Correlations
    story.append(Paragraph("3. Key Reconstructed Findings & Deterministic Correlations", h2))
    for f in payload["state"].get("findings", [])[:25]:
        story.append(
            Paragraph(
                f"• <b>[{escape(str(f.get('classification', '')))}]</b> {escape(str(f.get('statement', '')))}",
                body,
            )
        )
    for c in payload["state"].get("correlations", [])[:25]:
        story.append(
            Paragraph(
                f"• <b>Correlation ({escape(str(c.get('link_type', '')))}, causation={c.get('causation_established')}):</b> {escape(str(c.get('rationale', '')))}",
                body,
            )
        )

    # Timeline
    story.append(Paragraph("4. Chronological Timeline (Sample up to 25 events)", h2))
    for tl in payload["state"].get("timeline", [])[:25]:
        story.append(
            Paragraph(
                f"{escape(str(tl.get('timestamp', '')))} | [{escape(str(tl.get('domain', '')))}] {escape(str(tl.get('summary', '')))}",
                body,
            )
        )

    # Contradictions, Unknowns, Limitations, Challenges
    story.append(Paragraph("5. Contradictions, Unknowns, Limitations & Investigator Challenges", h2))
    for u in payload["state"].get("unknowns", [])[:15]:
        story.append(Paragraph(f"• Unknown: {escape(str(u))}", body))
    for lim in payload["state"].get("limitations", [])[:15]:
        story.append(Paragraph(f"• Limitation: {escape(str(lim))}", body))
    for ch in payload.get("challenges", []):
        story.append(
            Paragraph(
                f"• Challenge [{escape(ch['status'])}] on {escape(ch['target_claim_id'])}: {escape(ch['reason'])}",
                body,
            )
        )

    doc.build(story)

