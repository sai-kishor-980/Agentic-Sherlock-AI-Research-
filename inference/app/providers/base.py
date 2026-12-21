from abc import ABC, abstractmethod
import json
import re
from typing import Any, Optional

try:
    from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderStatus
except ImportError:  # When running from inside inference/ directory
    from app.schemas import InferenceRequest, InferenceResponse, ProviderStatus


def extract_json_object(text: str) -> Optional[dict[str, Any]]:
    """Parse strict JSON object from model output without fabricating missing fields."""
    cleaned = text.strip()
    if not cleaned:
        return None
    # Strip <think>...</think> blocks emitted by Qwen3 reasoning traces if present
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.DOTALL).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL)
    candidate = fence.group(1) if fence else cleaned
    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(candidate[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def validate_forensic_json_schema(parsed: Optional[dict[str, Any]]) -> tuple[bool, Optional[str]]:
    """
    Validate parsed forensic agent JSON against the required output contract:
    {findings: [{summary: str, artifact_ids|artifact_id}], unknowns: [str]}.
    Rejects malformed structures rather than silently accepting arbitrary dicts.
    """
    if not isinstance(parsed, dict):
        return False, "Response is not a JSON object."
    findings = parsed.get("findings")
    if not isinstance(findings, list):
        return False, "Missing or non-list 'findings' field."
    for idx, item in enumerate(findings):
        if not isinstance(item, dict):
            return False, f"findings[{idx}] is not an object."
        summary = item.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            return False, f"findings[{idx}] missing non-empty string 'summary'."
        has_ids = isinstance(item.get("artifact_ids"), list) or isinstance(item.get("artifact_id"), str)
        if not has_ids:
            return False, f"findings[{idx}] missing 'artifact_ids' list or 'artifact_id' string."
    unknowns = parsed.get("unknowns")
    if unknowns is not None and not isinstance(unknowns, list):
        return False, "'unknowns' must be a list when present."
    return True, None


class BaseInferenceProvider(ABC):
    """Explicit, non-substituting inference provider contract."""

    name: str

    @abstractmethod
    def status(self) -> ProviderStatus:
        raise NotImplementedError

    @abstractmethod
    def generate(self, request: InferenceRequest) -> InferenceResponse:
        raise NotImplementedError
