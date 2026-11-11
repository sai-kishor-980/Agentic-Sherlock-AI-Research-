from fastapi import FastAPI

from inference.app.providers.colab_gpu import ColabGPUProvider
from inference.app.providers.local_gpu import LocalGPUProvider, _ADAPTER_CONFIG
from inference.app.providers.prod_gpu import ProdGPUProvider
from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderName, ProviderStatus


app = FastAPI(title="Agentic Sherlock AI — Inference Gateway", version="0.1.0")


def get_provider(name: ProviderName):
    if name == "local_gpu":
        return LocalGPUProvider()
    if name == "colab_gpu":
        return ColabGPUProvider()
    return ProdGPUProvider()


@app.get("/health")
def health() -> dict:
    statuses: list[ProviderStatus] = [
        LocalGPUProvider().status(),
        ColabGPUProvider().status(),
        ProdGPUProvider().status(),
    ]
    return {
        "service": "Agentic Sherlock AI Inference Gateway",
        "providers": [s.model_dump() for s in statuses],
    }


@app.get("/v1/adapters")
def list_adapters() -> dict:
    return {"adapters": _ADAPTER_CONFIG, "local_status": LocalGPUProvider().status().model_dump()}


@app.post("/v1/generate", response_model=InferenceResponse)
def generate(request: InferenceRequest) -> InferenceResponse:
    provider = get_provider(request.provider)
    return provider.generate(request)

