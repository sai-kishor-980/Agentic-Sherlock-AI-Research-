from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from workers.app.agents import FIVE_FORENSIC_AGENTS, AgentSpec, build_agent_prompt, extract_deterministic_facts


def run_parallel_domain_agents(
    *,
    case_id: str,
    scenario_type: str,
    provider: str,
    artifacts: list[dict[str, Any]],
    evidence_remote_flags: dict[str, bool],
    infer_fn: Callable[[AgentSpec, str, str, list[str], bool], dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """
    Execute the 5 independent H-MACFR domain agents concurrently while enforcing:
    - Domain isolation (each agent sees only its domain artifacts)
    - Explicit NOT_IN_SCOPE when no evidence exists for that domain
    - Explicit remote_transfer_authorized enforcement per contributing evidence_id
    """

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
                "input_references": [],
                "output_references": [],
                "structured_output": {
                    "model_reasoning_status": "NOT_APPLICABLE",
                    "findings": [],
                    "entities": [],
                    "timeline": [],
                },
                "limitations": [f"No extracted artifacts in domain scope {spec.domain_scopes}."],
                "failure_details": None,
            }

        ev_ids = sorted({str(a["evidence_id"]) for a in scoped})
        art_ids = [str(a["id"]) for a in scoped]
        all_remote_ok = all(evidence_remote_flags.get(eid, False) for eid in ev_ids)
        det = extract_deterministic_facts(spec, scoped)

        prompt = build_agent_prompt(spec, case_id, scenario_type, scoped)
        inf_res = infer_fn(spec, prompt, provider, ev_ids, all_remote_ok)
        inf_status = inf_res.get("status", "FAILED")

        merged_output = {
            "model_reasoning_status": inf_status,
            "deterministic_summary": det["summary"],
            "deterministic_findings": [f.model_dump() for f in det["findings"]],
            "extracted_entities": det["entities"],
            "timeline": det["timeline"],
            "ai_interpretation": inf_res.get("structured_json"),
        }

        return spec.agent_name, {
            "agent_name": spec.agent_name,
            "adapter_name": spec.adapter_name,
            "status": inf_status,
            "provider": provider,
            "model_name": inf_res.get("model_name"),
            "runtime_version": inf_res.get("runtime_version"),
            "quantization": inf_res.get("quantization"),
            "execution_id": inf_res.get("execution_id"),
            "input_references": art_ids,
            "output_references": ev_ids,
            "structured_output": merged_output,
            "limitations": [],
            "failure_details": inf_res.get("failure_details"),
        }

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(_run_one, spec) for spec in FIVE_FORENSIC_AGENTS.values()]
        for fut in as_completed(futures):
            name, payload = fut.result()
            results[name] = payload
    return results

