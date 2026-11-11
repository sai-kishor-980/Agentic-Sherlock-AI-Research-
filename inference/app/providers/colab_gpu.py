import os
import time
from typing import Optional
import httpx

from inference.app.providers.base import BaseInferenceProvider, extract_json_object
from inference.app.providers.local_gpu import _ADAPTER_CONFIG
from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderStatus


class ColabGPUProvider(BaseInferenceProvider):
    """
    HTTPS client for user-configured Google Colab GPU bridge notebook
    (Agentic_Sherlock_Inference_Bridge.ipynb).
    Enforces explicit remote_transfer_authorized check before transmitting
    extracted forensic observations outside the local perimeter.
    """

    name = "colab_gpu"

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        self.base_url = (base_url or os.environ.get("INFERENCE_COLAB_URL", "")).strip().rstrip("/")
        self.api_key = (api_key or os.environ.get("INFERENCE_COLAB_API_KEY", "")).strip()
        self.timeout_seconds = timeout_seconds

    def status(self) -> ProviderStatus:
        if not self.base_url:
            return ProviderStatus(
                provider="colab_gpu",
                available=False,
                configured=False,
                details="INFERENCE_COLAB_URL is not configured. Colab GPU bridge requires an explicit endpoint.",
            )
        try:
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
            resp = httpx.get(f"{self.base_url}/health", headers=headers, timeout=5.0)
            if resp.status_code == 200:
                payload = resp.json()
                return ProviderStatus(
                    provider="colab_gpu",
                    available=True,
                    configured=True,
                    endpoint=self.base_url,
                    cuda_available=payload.get("cuda_available", True),
                    device_name=payload.get("device_name"),
                    loaded_base_models=payload.get("loaded_base_models", []),
                    available_adapters=payload.get("available_adapters", list(_ADAPTER_CONFIG.keys())),
                    details=payload.get("details", "Colab GPU bridge online."),
                )
            return ProviderStatus(
                provider="colab_gpu",
                available=False,
                configured=True,
                endpoint=self.base_url,
                details=f"Colab GPU bridge returned HTTP {resp.status_code}.",
            )
        except Exception as exc:
            return ProviderStatus(
                provider="colab_gpu",
                available=False,
                configured=True,
                endpoint=self.base_url,
                details=f"Colab GPU bridge unreachable: {exc}",
            )

    def generate(self, request: InferenceRequest) -> InferenceResponse:
        meta = _ADAPTER_CONFIG[request.adapter_name]
        if not request.remote_transfer_authorized:
            return InferenceResponse(
                execution_id=request.execution_id,
                status="BLOCKED",
                provider="colab_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version="remote-colab-bridge",
                quantization=meta["quantization"],
                failure_details=(
                    "Remote inference blocked: evidence lacks explicit remote_transfer_authorized approval."
                ),
            )
        if not self.base_url:
            return InferenceResponse(
                execution_id=request.execution_id,
                status="FAILED",
                provider="colab_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version="remote-colab-bridge",
                quantization=meta["quantization"],
                failure_details="INFERENCE_COLAB_URL is not configured; will not substitute another provider.",
            )

        t0 = time.perf_counter()
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        try:
            resp = httpx.post(
                f"{self.base_url}/v1/generate",
                headers=headers,
                json=request.model_dump(mode="json"),
                timeout=self.timeout_seconds,
            )
            resp.raise_for_status()
            data = resp.json()
            raw_text = data.get("raw_text", "")
            structured = data.get("structured_json") or extract_json_object(raw_text)
            if structured is None:
                return InferenceResponse(
                    execution_id=request.execution_id,
                    status="FAILED",
                    provider="colab_gpu",
                    model_name=data.get("model_name", meta["base_model"]),
                    adapter_name=request.adapter_name,
                    runtime_version=data.get("runtime_version", "colab-gpu"),
                    quantization=data.get("quantization", meta["quantization"]),
                    raw_text=raw_text,
                    failure_details="Colab bridge response missing valid structured JSON.",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            return InferenceResponse(
                execution_id=request.execution_id,
                status="COMPLETED",
                provider="colab_gpu",
                model_name=data.get("model_name", meta["base_model"]),
                adapter_name=request.adapter_name,
                runtime_version=data.get("runtime_version", "colab-gpu"),
                quantization=data.get("quantization", meta["quantization"]),
                raw_text=raw_text,
                structured_json=structured,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            return InferenceResponse(
                execution_id=request.execution_id,
                status="FAILED",
                provider="colab_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version="remote-colab-bridge",
                quantization=meta["quantization"],
                failure_details=f"Colab GPU inference request failed: {exc}",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

