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


class BaseInferenceProvider(ABC):
    """Explicit, non-substituting inference provider contract."""

    name: str

    @abstractmethod
    def status(self) -> ProviderStatus:
        raise NotImplementedError

    @abstractmethod
    def generate(self, request: InferenceRequest) -> InferenceResponse:
        raise NotImplementedError

