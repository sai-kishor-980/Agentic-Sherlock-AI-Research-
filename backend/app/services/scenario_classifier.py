"""Evidence-grounded automated attack scenario identification for Agentic Sherlock AI.

Derives case scenario classification strictly from observed normalized artifacts,
epistemic correlations, and agent findings without hallucination or pre-assumed labels.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    AgentExecution,
    Case,
    CorrelationLink,
    ExecutionState,
    NormalizedArtifactRecord,
    ScenarioType,
)


def identify_case_scenario(db: Session, *, case: Case) -> dict[str, Any]:
    """Identify the likely incident scenario from observed forensic telemetry and correlations."""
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
    correlations = list(
        db.execute(
            select(CorrelationLink).where(
                CorrelationLink.case_id == case.id,
                CorrelationLink.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )
    agent_runs = list(
        db.execute(
            select(AgentExecution).where(
                AgentExecution.case_id == case.id,
                AgentExecution.organization_id == case.organization_id,
                AgentExecution.status != ExecutionState.STALE,
            )
        )
        .scalars()
        .all()
    )

    if not artifacts:
        case.scenario_type = ScenarioType.UNIDENTIFIED
        case.identified_scenario_confidence = 0.0
        case.scenario_identification_rationale = (
            "Insufficient evidence: zero normalized artifacts extracted; scenario remains UNIDENTIFIED."
        )
        db.flush()
        return {
            "scenario_type": case.scenario_type.value,
            "confidence": case.identified_scenario_confidence,
            "rationale": case.scenario_identification_rationale,
            "signals": {},
        }

    scores: dict[str, float] = {
        ScenarioType.PHISHING.value: 0.0,
        ScenarioType.RANSOMWARE.value: 0.0,
        ScenarioType.UNAUTHORIZED_ACCESS.value: 0.0,
    }
    signals: dict[str, list[str]] = {
        ScenarioType.PHISHING.value: [],
        ScenarioType.RANSOMWARE.value: [],
        ScenarioType.UNAUTHORIZED_ACCESS.value: [],
    }

    for art in artifacts:
        domain = (art.artifact_domain or "").lower()
        atype = (art.artifact_type or "").lower()
        blob = json.dumps(
            {"summary": art.summary, "type": atype, "payload": art.payload or {}},
            default=str,
        ).lower()

        # Phishing / Initial Access Delivery signals
        if domain == "email" or "eml" in atype or "email" in atype:
            scores[ScenarioType.PHISHING.value] += 1.6
            signals[ScenarioType.PHISHING.value].append(f"Email artifact ({art.source_filename})")
        if any(k in blob for k in ("spf=fail", "dkim=fail", "dmarc=fail", "reply-to", "phish", "payroll", "invoice", "lure", ".lnk")):
            scores[ScenarioType.PHISHING.value] += 1.3
            signals[ScenarioType.PHISHING.value].append(f"Phishing/lure indicator in {art.source_filename}")
        if any(k in blob for k in ("http://", "https://")) and domain in {"email", "network", "browser", "disk"}:
            scores[ScenarioType.PHISHING.value] += 0.6

        # Ransomware signals
        if any(k in blob for k in ("vssadmin", "shadowcopy", "wbadmin", "bcdedit", "recoveryenabled", "ransom", "readme_decrypt", ".locked", ".enc", "encrypt")):
            scores[ScenarioType.RANSOMWARE.value] += 2.0
            signals[ScenarioType.RANSOMWARE.value].append(f"Encryption/recovery-inhibition trace in {art.source_filename}")

        # Unauthorized Access / Credential & Lateral Movement signals
        if any(k in blob for k in ("4625", "4624", "logon", "brute", "rdp", "3389", "smb", "445", "psexec", "runkey", "run\\", "schtasks", "lsass", "mimikatz", "ssh", "unauthorized")):
            scores[ScenarioType.UNAUTHORIZED_ACCESS.value] += 1.5
            signals[ScenarioType.UNAUTHORIZED_ACCESS.value].append(f"Access/persistence trace in {art.source_filename}")

    for link in correlations:
        ltype = (link.link_type or "").lower()
        rat = (link.rationale or "").lower()
        weight = 1.4 if link.causation_established else 0.7
        if any(k in ltype or k in rat for k in ("email", "url", "lure", "attachment", "lnk")):
            scores[ScenarioType.PHISHING.value] += weight
            signals[ScenarioType.PHISHING.value].append(f"Correlation {link.link_type} (conf={link.confidence:.2f})")
        if any(k in ltype or k in rat for k in ("ransom", "encrypt", "shadow")):
            scores[ScenarioType.RANSOMWARE.value] += weight
            signals[ScenarioType.RANSOMWARE.value].append(f"Correlation {link.link_type}")
        if any(k in ltype or k in rat for k in ("logon", "lateral", "process", "registry", "persistence", "c2", "beacon")):
            scores[ScenarioType.UNAUTHORIZED_ACCESS.value] += weight
            signals[ScenarioType.UNAUTHORIZED_ACCESS.value].append(f"Correlation {link.link_type} (conf={link.confidence:.2f})")

    for ar in agent_runs:
        out_text = json.dumps(ar.structured_output or {}, default=str).lower()
        if any(k in out_text for k in ("phish", "spearphish", "malicious attachment", "lure")):
            scores[ScenarioType.PHISHING.value] += 0.9
        if any(k in out_text for k in ("ransom", "shadow copy", "mass encryption")):
            scores[ScenarioType.RANSOMWARE.value] += 0.9
        if any(k in out_text for k in ("unauthorized", "credential", "lateral movement", "persistence", "brute force", "c2")):
            scores[ScenarioType.UNAUTHORIZED_ACCESS.value] += 0.9

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    top_name, top_score = ranked[0]
    second_name, second_score = ranked[1]

    if top_score < 1.2:
        chosen = ScenarioType.GENERAL
        confidence = round(min(0.45, 0.2 + top_score * 0.15), 2)
        rationale = (
            f"Observed {len(artifacts)} normalized artifact(s), but no strong attack-family signature crossed classification threshold; "
            f"classified as general/review pending further evidence."
        )
    elif second_score >= 2.0 and second_score >= top_score * 0.78:
        chosen = ScenarioType.MIXED
        total = max(top_score + second_score, 1.0)
        confidence = round(min(0.92, 0.55 + (top_score / total) * 0.35), 2)
        rationale = (
            f"Multi-stage indicators detected across '{top_name}' (score {top_score:.1f}) and '{second_name}' (score {second_score:.1f}) "
            f"over {len(artifacts)} artifacts and {len(correlations)} correlation link(s)."
        )
    else:
        chosen = ScenarioType(top_name)
        total_scores = max(sum(scores.values()), 1.0)
        dominance = top_score / total_scores
        confidence = round(min(0.96, max(0.5, 0.45 + dominance * 0.45 + min(top_score, 5.0) * 0.02)), 2)
        top_evidence = list(dict.fromkeys(signals[top_name]))[:4]
        rationale = (
            f"Automatically identified '{chosen.value}' (score {top_score:.1f}) from {len(artifacts)} normalized artifacts: "
            + ("; ".join(top_evidence) if top_evidence else "artifact telemetry distribution.")
        )

    case.scenario_type = chosen
    case.identified_scenario_confidence = confidence
    case.scenario_identification_rationale = rationale
    db.flush()

    return {
        "scenario_type": chosen.value,
        "confidence": confidence,
        "rationale": rationale,
        "signals": {k: list(dict.fromkeys(v))[:5] for k, v in signals.items() if v},
    }

