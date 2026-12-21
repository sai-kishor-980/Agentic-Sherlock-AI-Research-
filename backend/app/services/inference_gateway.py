import os
import sys
import uuid
from pathlib import Path
from typing import Any, Optional

import httpx

from app.core.config import get_settings
from app.models.entities import InferenceProviderName

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from inference.app.providers.base import extract_json_object  # noqa: E402
from inference.app.providers.colab_gpu import ColabGPUProvider  # noqa: E402
from inference.app.providers.external_apis import (  # noqa: E402
    GoogleAIStudioProvider,
    GroqProvider,
    NvidiaNIMProvider,
    XAIGrokProvider,
)
from inference.app.providers.local_gpu import LocalGPUProvider, _ADAPTER_CONFIG  # noqa: E402
from inference.app.providers.prod_gpu import ProdGPUProvider  # noqa: E402
from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderStatus  # noqa: E402


class InferenceGateway:
    """
    Central gateway bridging backend orchestration to the selected inference provider
    (`local_gpu`, `colab_gpu`, `prod_gpu`). Strictly enforces:
    - No silent auto-switching across providers.
    - Explicit remote_transfer_authorized gating on remote providers.
    - Full model/adapter/quantization/execution provenance on every attempt.
    """

    def __init__(self) -> None:
        self.settings = get_settings()

    def _resolve_provider_name(self, explicit: Optional[InferenceProviderName | str]) -> str:
        if isinstance(explicit, InferenceProviderName):
            return explicit.value
        if explicit:
            return str(explicit)
        return self.settings.inference_default_provider

    def get_provider_statuses(self) -> list[dict[str, Any]]:
        local_status = LocalGPUProvider(self.settings.model_adapters_root).status()
        colab_status = ColabGPUProvider(
            base_url=self.settings.inference_colab_url,
            api_key=self.settings.inference_colab_api_key,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        prod_status = ProdGPUProvider(
            base_url=self.settings.inference_prod_gpu_url,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        gemini_status = GoogleAIStudioProvider(
            api_key=self.settings.gemini_api_key or None,
            model_id=self.settings.google_ai_studio_model,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        nvidia_status = NvidiaNIMProvider(
            api_key=self.settings.nvidia_api_key or None,
            model_id=self.settings.nvidia_nim_model,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        grok_status = XAIGrokProvider(
            api_key=self.settings.xai_api_key or None,
            model_id=self.settings.xai_grok_model,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        groq_status = GroqProvider(
            api_key=self.settings.groq_api_key or None,
            model_id=self.settings.groq_model,
            timeout_seconds=self.settings.inference_request_timeout_seconds,
        ).status()
        return [
            s.model_dump()
            for s in (
                local_status,
                colab_status,
                prod_status,
                gemini_status,
                nvidia_status,
                grok_status,
                groq_status,
            )
        ]

    def invoke(
        self,
        *,
        provider_name: Optional[InferenceProviderName | str],
        agent_name: str,
        adapter_name: str,
        system_prompt: str,
        user_prompt: str,
        evidence_ids: list[str],
        remote_transfer_authorized: bool,
        execution_id: Optional[str] = None,
    ) -> InferenceResponse:
        pname = self._resolve_provider_name(provider_name)
        exec_id = execution_id or str(uuid.uuid4())
        req = InferenceRequest(
            execution_id=exec_id,
            provider=pname,  # type: ignore[arg-type]
            agent_name=agent_name,
            adapter_name=adapter_name,  # type: ignore[arg-type]
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            evidence_ids=evidence_ids,
            remote_transfer_authorized=remote_transfer_authorized,
        )

        if pname == "local_gpu":
            if os.environ.get("SHERLOCK_LOCAL_GPU_VIA_HTTP") == "1" and self.settings.inference_local_gpu_url:
                return self._post_http(
                    url=f"{self.settings.inference_local_gpu_url.rstrip('/')}/v1/generate",
                    req=req,
                    headers={},
                )
            return LocalGPUProvider(self.settings.model_adapters_root).generate(req)

        if pname == "colab_gpu":
            return ColabGPUProvider(
                base_url=self.settings.inference_colab_url,
                api_key=self.settings.inference_colab_api_key,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        if pname == "prod_gpu":
            return ProdGPUProvider(
                base_url=self.settings.inference_prod_gpu_url,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        if pname == "google_ai_studio":
            return GoogleAIStudioProvider(
                api_key=self.settings.gemini_api_key or None,
                model_id=self.settings.google_ai_studio_model,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        if pname == "nvidia_nim":
            return NvidiaNIMProvider(
                api_key=self.settings.nvidia_api_key or None,
                model_id=self.settings.nvidia_nim_model,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        if pname == "xai_grok":
            return XAIGrokProvider(
                api_key=self.settings.xai_api_key or None,
                model_id=self.settings.xai_grok_model,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        if pname == "groq":
            return GroqProvider(
                api_key=self.settings.groq_api_key or None,
                model_id=self.settings.groq_model,
                timeout_seconds=self.settings.inference_request_timeout_seconds,
            ).generate(req)

        meta = _ADAPTER_CONFIG.get(adapter_name, {"base_model": "unknown", "quantization": "unknown"})
        return InferenceResponse(
            execution_id=exec_id,
            status="FAILED",
            provider="local_gpu",
            model_name=meta["base_model"],
            adapter_name=adapter_name,
            runtime_version="unknown",
            quantization=meta["quantization"],
            failure_details=f"Unsupported provider '{pname}'. No implicit fallback permitted.",
        )

    def _post_http(self, *, url: str, req: InferenceRequest, headers: dict[str, str]) -> InferenceResponse:
        meta = _ADAPTER_CONFIG[req.adapter_name]
        try:
            resp = httpx.post(
                url,
                headers=headers,
                json=req.model_dump(mode="json"),
                timeout=self.settings.inference_request_timeout_seconds,
            )
            resp.raise_for_status()
            data = resp.json()
            raw_text = data.get("raw_text", "")
            structured = data.get("structured_json") or extract_json_object(raw_text)
            if structured is None:
                return InferenceResponse(
                    execution_id=req.execution_id,
                    status="FAILED",
                    provider=req.provider,
                    model_name=data.get("model_name", meta["base_model"]),
                    adapter_name=req.adapter_name,
                    runtime_version=data.get("runtime_version", "http-gateway"),
                    quantization=data.get("quantization", meta["quantization"]),
                    raw_text=raw_text,
                    failure_details="Inference HTTP server returned non-JSON payload.",
                )
            return InferenceResponse(
                execution_id=req.execution_id,
                status="COMPLETED",
                provider=req.provider,
                model_name=data.get("model_name", meta["base_model"]),
                adapter_name=req.adapter_name,
                runtime_version=data.get("runtime_version", "http-gateway"),
                quantization=data.get("quantization", meta["quantization"]),
                raw_text=raw_text,
                structured_json=structured,
            )
        except Exception as exc:
            return InferenceResponse(
                execution_id=req.execution_id,
                status="FAILED",
                provider=req.provider,
                model_name=meta["base_model"],
                adapter_name=req.adapter_name,
                runtime_version="http-gateway",
                quantization=meta["quantization"],
                failure_details=f"Inference gateway HTTP failure: {exc}",
            )

