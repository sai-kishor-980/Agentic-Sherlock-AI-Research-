import importlib.metadata
import os
import threading
import time
from pathlib import Path
from typing import Any, Optional

from inference.app.providers.base import BaseInferenceProvider, extract_json_object
from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderStatus

_RUNTIME_IMPORT_LOCK = threading.Lock()
_CACHED_RUNTIME_PROBE: Optional[tuple[bool, Optional[str], Optional[str], str]] = None


_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_ADAPTERS_ROOT = _PROJECT_ROOT / "models" / "adapters"

_ADAPTER_CONFIG = {
    "disk": {"base_model": "Qwen/Qwen3-8B", "quantization": "4bit-nf4", "dir": "disk"},
    "logs": {"base_model": "Qwen/Qwen3-8B", "quantization": "4bit-nf4", "dir": "logs"},
    "memory": {"base_model": "Qwen/Qwen3-8B", "quantization": "4bit-nf4", "dir": "memory"},
    "registry": {"base_model": "Qwen/Qwen3-8B", "quantization": "4bit-nf4", "dir": "registry"},
    "base_cybersecurity": {"base_model": "Qwen/Qwen3-8B", "quantization": "4bit-nf4", "dir": "base_cybersecurity"},
    "network": {"base_model": "unsloth/Qwen2.5-7B-Instruct-bnb-4bit", "quantization": "bnb-4bit", "dir": "network"},
}


class LocalGPUProvider(BaseInferenceProvider):
    """
    Hosts verified local PEFT/LoRA adapters in models/adapters/ across isolated
    base-model slots:
      - Qwen/Qwen3-8B -> disk, logs, memory, registry, base_cybersecurity
      - unsloth/Qwen2.5-7B-Instruct-bnb-4bit -> network
    Fails explicitly with honest hardware/runtime diagnostics if CUDA GPU or
    required PEFT/Transformers packages are unavailable. Never mocks inference.
    """

    name = "local_gpu"

    def __init__(self, adapters_root: Optional[Path] = None) -> None:
        env_root = os.environ.get("MODEL_ADAPTERS_ROOT")
        self.adapters_root = Path(adapters_root or env_root or _DEFAULT_ADAPTERS_ROOT)
        self._slots: dict[str, tuple[Any, Any, str]] = {}

    def _check_runtime(self) -> tuple[bool, Optional[str], Optional[str], str]:
        global _CACHED_RUNTIME_PROBE
        with _RUNTIME_IMPORT_LOCK:
            if _CACHED_RUNTIME_PROBE is not None:
                return _CACHED_RUNTIME_PROBE
            try:
                import torch  # type: ignore
                import transformers  # type: ignore
                import peft  # type: ignore
            except Exception as exc:
                _CACHED_RUNTIME_PROBE = (False, None, None, f"Local GPU inference dependencies missing: {exc}")
                return _CACHED_RUNTIME_PROBE

            runtime_str = f"torch={torch.__version__}, transformers={transformers.__version__}, peft={peft.__version__}"
            if not torch.cuda.is_available():
                _CACHED_RUNTIME_PROBE = (
                    False,
                    runtime_str,
                    None,
                    "No CUDA GPU detected on host (CPU-only PyTorch). Cannot run 7B/8B 4-bit LoRA adapters locally.",
                )
                return _CACHED_RUNTIME_PROBE
            device_name = torch.cuda.get_device_name(0)
            _CACHED_RUNTIME_PROBE = (
                True,
                runtime_str,
                device_name,
                f"CUDA ready on {device_name}",
            )
            return _CACHED_RUNTIME_PROBE

    def _available_adapters(self) -> list[str]:
        found: list[str] = []
        for key, meta in _ADAPTER_CONFIG.items():
            cfg = self.adapters_root / meta["dir"] / "adapter_config.json"
            weights = self.adapters_root / meta["dir"] / "adapter_model.safetensors"
            if cfg.exists() and weights.exists():
                found.append(key)
        return found

    def status(self) -> ProviderStatus:
        ok, runtime_ver, dev_name, msg = self._check_runtime()
        return ProviderStatus(
            provider="local_gpu",
            available=ok,
            configured=self.adapters_root.exists(),
            endpoint="in-process-cuda",
            cuda_available=ok,
            device_name=dev_name,
            loaded_base_models=list(self._slots.keys()),
            available_adapters=self._available_adapters(),
            details=f"{msg} ({runtime_ver})" if runtime_ver else msg,
        )

    def _ensure_slot_loaded(self, adapter_name: str) -> tuple[Any, Any, str]:
        import torch  # type: ignore
        from peft import PeftModel  # type: ignore
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig  # type: ignore

        meta = _ADAPTER_CONFIG[adapter_name]
        base_id = os.environ.get(
            "QWEN25_NETWORK_BASE_MODEL" if adapter_name == "network" else "QWEN3_BASE_MODEL",
            meta["base_model"],
        )
        adapter_path = self.adapters_root / meta["dir"]
        if not (adapter_path / "adapter_model.safetensors").exists():
            raise FileNotFoundError(f"Missing staged adapter weights at {adapter_path}")

        slot_key = base_id
        if slot_key not in self._slots:
            bnb_cfg = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16,
                bnb_4bit_use_double_quant=True,
            )
            tokenizer = AutoTokenizer.from_pretrained(str(adapter_path), trust_remote_code=False)
            if tokenizer.pad_token is None:
                tokenizer.pad_token = tokenizer.eos_token
            base_model = AutoModelForCausalLM.from_pretrained(
                base_id,
                quantization_config=bnb_cfg,
                device_map="auto",
                trust_remote_code=False,
            )
            peft_model = PeftModel.from_pretrained(base_model, str(adapter_path), adapter_name=adapter_name)
            self._slots[slot_key] = (peft_model, tokenizer, f"transformers/peft {importlib.metadata.version('peft')}")
        else:
            peft_model, tokenizer, ver = self._slots[slot_key]
            if adapter_name not in getattr(peft_model, "peft_config", {}):
                peft_model.load_adapter(str(adapter_path), adapter_name=adapter_name)
            self._slots[slot_key] = (peft_model, tokenizer, ver)

        peft_model, tokenizer, runtime_ver = self._slots[slot_key]
        peft_model.set_adapter(adapter_name)
        return peft_model, tokenizer, runtime_ver

    def generate(self, request: InferenceRequest) -> InferenceResponse:
        meta = _ADAPTER_CONFIG[request.adapter_name]
        ok, runtime_ver, _dev, msg = self._check_runtime()
        if not ok:
            return InferenceResponse(
                execution_id=request.execution_id,
                status="FAILED",
                provider="local_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version=runtime_ver or "unavailable",
                quantization=meta["quantization"],
                failure_details=msg,
            )

        t0 = time.perf_counter()
        try:
            import torch  # type: ignore

            model, tokenizer, loaded_ver = self._ensure_slot_loaded(request.adapter_name)
            messages = [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_prompt},
            ]
            prompt_text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
            inputs = tokenizer(prompt_text, return_tensors="pt").to(model.device)
            with torch.inference_mode():
                out = model.generate(
                    **inputs,
                    max_new_tokens=request.max_new_tokens,
                    do_sample=request.temperature > 0.0,
                    temperature=max(request.temperature, 1e-4) if request.temperature > 0.0 else None,
                    pad_token_id=tokenizer.pad_token_id,
                )
            gen_tokens = out[0][inputs["input_ids"].shape[-1] :]
            raw_text = tokenizer.decode(gen_tokens, skip_special_tokens=True)
            parsed = extract_json_object(raw_text)
            if parsed is None:
                return InferenceResponse(
                    execution_id=request.execution_id,
                    status="FAILED",
                    provider="local_gpu",
                    model_name=meta["base_model"],
                    adapter_name=request.adapter_name,
                    runtime_version=loaded_ver,
                    quantization=meta["quantization"],
                    raw_text=raw_text,
                    failure_details="Model output could not be parsed into required strict JSON schema.",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            return InferenceResponse(
                execution_id=request.execution_id,
                status="COMPLETED",
                provider="local_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version=loaded_ver,
                quantization=meta["quantization"],
                raw_text=raw_text,
                structured_json=parsed,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        except Exception as exc:
            return InferenceResponse(
                execution_id=request.execution_id,
                status="FAILED",
                provider="local_gpu",
                model_name=meta["base_model"],
                adapter_name=request.adapter_name,
                runtime_version=runtime_ver or "unknown",
                quantization=meta["quantization"],
                failure_details=f"Local GPU inference exception: {exc}",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

