from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
import random
import time
from typing import Any, Optional

import httpx

from inference.app.providers.base import (
    BaseInferenceProvider,
    extract_json_object,
    validate_forensic_json_schema,
)
from inference.app.schemas import InferenceRequest, InferenceResponse, ProviderName, ProviderStatus


def _compute_adaptive_max_tokens(request: InferenceRequest, *, is_retry: bool = False) -> int:
    """Allocate output tokens based on prompt/evidence size within bounded experimental limits."""
    base_budget = request.max_new_tokens
    if len(request.user_prompt) > 3500:
        base_budget = max(base_budget, 1800)
    if is_retry:
        base_budget = max(base_budget, 2200)
    return min(2400, base_budget)


def _retry_sleep_seconds(attempt: int, resp: Optional[httpx.Response] = None) -> float:
    if resp is not None:
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            try:
                return min(15.0, max(0.5, float(retry_after)))
            except ValueError:
                pass
    return min(15.0, 0.75 * (2**attempt) + random.uniform(0.15, 0.75))


def _build_provenance(
    *,
    provider: ProviderName,
    model_id: str,
    api_version: str,
    request: InferenceRequest,
    retries: int,
    rate_limit_retries: int = 0,
    truncation_retries: int = 0,
    retry_reasons: Optional[list[str]] = None,
    adaptive_max_tokens: Optional[int] = None,
    schema_valid: Optional[bool] = None,
    schema_error: Optional[str] = None,
    usage: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build reproducible experimental provenance record without exposing API secrets."""
    usage = usage or {}
    return {
        "provider": provider,
        "model_id": model_id,
        "api_version": api_version,
        "experiment_date": datetime.now(timezone.utc).date().isoformat(),
        "temperature": request.temperature,
        "max_new_tokens": request.max_new_tokens,
        "adaptive_max_tokens": adaptive_max_tokens or request.max_new_tokens,
        "system_prompt_sha256": hashlib.sha256(request.system_prompt.encode("utf-8")).hexdigest(),
        "evidence_ids_count": len(request.evidence_ids),
        "attempt": retries + 1,
        "retries": retries,
        "rate_limit_retries": rate_limit_retries,
        "truncation_retries": truncation_retries,
        "retry_reasons": retry_reasons or [],
        "schema_valid": schema_valid,
        "schema_error": schema_error,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "total_tokens": usage.get("total_tokens"),
        "remote_transfer_authorized": request.remote_transfer_authorized,
    }


def _blocked_response(
    *,
    provider: ProviderName,
    model_id: str,
    api_version: str,
    request: InferenceRequest,
) -> InferenceResponse:
    return InferenceResponse(
        execution_id=request.execution_id,
        status="BLOCKED",
        provider=provider,
        model_name=model_id,
        adapter_name=request.adapter_name,
        runtime_version=api_version,
        quantization="cloud-api",
        failure_details=(
            "Remote external API inference blocked: evidence lacks explicit "
            "remote_transfer_authorized approval."
        ),
        provenance=_build_provenance(
            provider=provider,
            model_id=model_id,
            api_version=api_version,
            request=request,
            retries=0,
        ),
    )


def _missing_key_response(
    *,
    provider: ProviderName,
    model_id: str,
    api_version: str,
    env_var_hint: str,
    request: InferenceRequest,
) -> InferenceResponse:
    return InferenceResponse(
        execution_id=request.execution_id,
        status="FAILED",
        provider=provider,
        model_name=model_id,
        adapter_name=request.adapter_name,
        runtime_version=api_version,
        quantization="cloud-api",
        failure_details=f"{env_var_hint} is not configured; will not substitute another provider.",
        provenance=_build_provenance(
            provider=provider,
            model_id=model_id,
            api_version=api_version,
            request=request,
            retries=0,
        ),
    )


class GoogleAIStudioProvider(BaseInferenceProvider):
    """Google AI Studio (Gemini) REST provider with strict schema validation, truncation recovery & jittered backoff."""

    name: ProviderName = "google_ai_studio"
    api_version = "v1beta"
    base_url = "https://generativelanguage.googleapis.com/v1beta"

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_id: Optional[str] = None,
        timeout_seconds: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        self.api_key = (
            api_key
            or os.environ.get("GEMINI_API_KEY")
            or os.environ.get("GOOGLE_API_KEY")
            or ""
        ).strip()
        self.model_id = (
            model_id or os.environ.get("GOOGLE_AI_STUDIO_MODEL") or "gemini-3.5-flash-lite"
        ).strip()
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries

    def status(self) -> ProviderStatus:
        configured = bool(self.api_key)
        return ProviderStatus(
            provider="google_ai_studio",
            available=configured,
            configured=configured,
            endpoint=f"{self.base_url}/models/{self.model_id}:generateContent",
            loaded_base_models=[self.model_id] if configured else [],
            details=(
                f"Google AI Studio configured for pinned model '{self.model_id}'."
                if configured
                else "GEMINI_API_KEY / GOOGLE_API_KEY is not set."
            ),
        )

    def generate(self, request: InferenceRequest) -> InferenceResponse:
        if not request.remote_transfer_authorized:
            return _blocked_response(
                provider="google_ai_studio",
                model_id=self.model_id,
                api_version=self.api_version,
                request=request,
            )
        if not self.api_key:
            return _missing_key_response(
                provider="google_ai_studio",
                model_id=self.model_id,
                api_version=self.api_version,
                env_var_hint="GEMINI_API_KEY",
                request=request,
            )

        url = f"{self.base_url}/models/{self.model_id}:generateContent"
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}

        t0 = time.perf_counter()
        last_error = ""
        rate_limit_retries = 0
        truncation_retries = 0
        retry_reasons: list[str] = []
        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_tokens_sum = 0
        has_usage = False
        last_raw_text = ""
        adaptive_tokens = _compute_adaptive_max_tokens(request, is_retry=False)

        for attempt in range(self.max_retries + 1):
            is_trunc_retry = truncation_retries > 0
            adaptive_tokens = _compute_adaptive_max_tokens(request, is_retry=is_trunc_retry)
            user_text = request.user_prompt
            if is_trunc_retry:
                user_text = (
                    f"{request.user_prompt}\n\n"
                    "[RETRY INSTRUCTION: Your previous output was truncated or invalid JSON. "
                    "Return ONLY compact, valid JSON matching the exact schema with concise summaries. "
                    "Do NOT invent any new evidence or artifact IDs.]"
                )
            payload: dict[str, Any] = {
                "system_instruction": {"parts": [{"text": request.system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_text}]}],
                "generationConfig": {
                    "temperature": request.temperature,
                    "maxOutputTokens": adaptive_tokens,
                    "responseMimeType": "application/json",
                },
            }

            try:
                resp = httpx.post(url, headers=headers, json=payload, timeout=self.timeout_seconds)
                if resp.status_code == 200:
                    data = resp.json()
                    candidates = data.get("candidates") or []
                    finish_reason = candidates[0].get("finishReason", "") if candidates else ""
                    parts = (
                        candidates[0].get("content", {}).get("parts", [])
                        if candidates
                        else []
                    )
                    raw_text = "".join(p.get("text", "") for p in parts)
                    last_raw_text = raw_text
                    usage_meta = data.get("usageMetadata") or {}
                    if usage_meta:
                        has_usage = True
                        total_prompt_tokens += int(usage_meta.get("promptTokenCount") or 0)
                        total_completion_tokens += int(usage_meta.get("candidatesTokenCount") or 0)
                        total_tokens_sum += int(usage_meta.get("totalTokenCount") or 0)

                    parsed = extract_json_object(raw_text)
                    schema_ok, schema_err = validate_forensic_json_schema(parsed)
                    if schema_ok:
                        return InferenceResponse(
                            execution_id=request.execution_id,
                            status="COMPLETED",
                            provider="google_ai_studio",
                            model_name=self.model_id,
                            adapter_name=request.adapter_name,
                            runtime_version=self.api_version,
                            quantization="cloud-api",
                            raw_text=raw_text,
                            structured_json=parsed,
                            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            provenance=_build_provenance(
                                provider="google_ai_studio",
                                model_id=self.model_id,
                                api_version=self.api_version,
                                request=request,
                                retries=rate_limit_retries + truncation_retries,
                                rate_limit_retries=rate_limit_retries,
                                truncation_retries=truncation_retries,
                                retry_reasons=retry_reasons,
                                adaptive_max_tokens=adaptive_tokens,
                                schema_valid=True,
                                usage={
                                    "prompt_tokens": total_prompt_tokens if has_usage else None,
                                    "completion_tokens": total_completion_tokens if has_usage else None,
                                    "total_tokens": total_tokens_sum if has_usage else None,
                                },
                            ),
                        )

                    last_error = f"Schema/JSON validation failed ({finish_reason or 'unknown'}): {schema_err}"
                    if truncation_retries < 1 and attempt < self.max_retries:
                        truncation_retries += 1
                        retry_reasons.append(f"truncation_or_schema:{schema_err}")
                        time.sleep(0.25)
                        continue
                    break

                last_error = f"HTTP {resp.status_code}: {resp.text[:300]}"
                if resp.status_code not in (429, 500, 502, 503, 504):
                    break
                if attempt < self.max_retries:
                    rate_limit_retries += 1
                    retry_reasons.append(f"http_{resp.status_code}")
                    time.sleep(_retry_sleep_seconds(rate_limit_retries - 1, resp))
                    continue
            except Exception as exc:
                last_error = str(exc)
                if attempt < self.max_retries:
                    rate_limit_retries += 1
                    retry_reasons.append(f"exception:{type(exc).__name__}")
                    time.sleep(_retry_sleep_seconds(rate_limit_retries - 1))
                    continue

        return InferenceResponse(
            execution_id=request.execution_id,
            status="FAILED",
            provider="google_ai_studio",
            model_name=self.model_id,
            adapter_name=request.adapter_name,
            runtime_version=self.api_version,
            quantization="cloud-api",
            raw_text=last_raw_text,
            structured_json=None,
            failure_details=f"Google AI Studio request failed: {last_error}",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            provenance=_build_provenance(
                provider="google_ai_studio",
                model_id=self.model_id,
                api_version=self.api_version,
                request=request,
                retries=rate_limit_retries + truncation_retries,
                rate_limit_retries=rate_limit_retries,
                truncation_retries=truncation_retries,
                retry_reasons=retry_reasons,
                adaptive_max_tokens=adaptive_tokens,
                schema_valid=False,
                schema_error=last_error,
                usage={
                    "prompt_tokens": total_prompt_tokens if has_usage else None,
                    "completion_tokens": total_completion_tokens if has_usage else None,
                    "total_tokens": total_tokens_sum if has_usage else None,
                },
            ),
        )


class _OpenAICompatibleExternalProvider(BaseInferenceProvider):
    """Shared client for OpenAI-compatible external APIs (NVIDIA NIM, xAI Grok, Groq)."""

    name: ProviderName
    api_version: str = "v1-chat-completions"
    endpoint_url: str
    env_key_name: str
    env_model_name: str
    default_model_id: str

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_id: Optional[str] = None,
        timeout_seconds: float = 120.0,
        max_retries: int = 3,
    ) -> None:
        self.api_key = (api_key or os.environ.get(self.env_key_name) or "").strip()
        self.model_id = (
            model_id or os.environ.get(self.env_model_name) or self.default_model_id
        ).strip()
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries

    def status(self) -> ProviderStatus:
        configured = bool(self.api_key)
        return ProviderStatus(
            provider=self.name,
            available=configured,
            configured=configured,
            endpoint=self.endpoint_url,
            loaded_base_models=[self.model_id] if configured else [],
            details=(
                f"{self.name} configured for pinned model '{self.model_id}'."
                if configured
                else f"{self.env_key_name} is not set."
            ),
        )

    def generate(self, request: InferenceRequest) -> InferenceResponse:
        if not request.remote_transfer_authorized:
            return _blocked_response(
                provider=self.name,
                model_id=self.model_id,
                api_version=self.api_version,
                request=request,
            )
        if not self.api_key:
            return _missing_key_response(
                provider=self.name,
                model_id=self.model_id,
                api_version=self.api_version,
                env_var_hint=self.env_key_name,
                request=request,
            )

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        t0 = time.perf_counter()
        last_error = ""
        rate_limit_retries = 0
        truncation_retries = 0
        retry_reasons: list[str] = []
        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_tokens_sum = 0
        has_usage = False
        last_raw_text = ""
        adaptive_tokens = _compute_adaptive_max_tokens(request, is_retry=False)

        for attempt in range(self.max_retries + 1):
            is_trunc_retry = truncation_retries > 0
            adaptive_tokens = _compute_adaptive_max_tokens(request, is_retry=is_trunc_retry)
            user_text = request.user_prompt
            if is_trunc_retry:
                user_text = (
                    f"{request.user_prompt}\n\n"
                    "[RETRY INSTRUCTION: Your previous output was truncated or invalid JSON. "
                    "Return ONLY compact, valid JSON matching the exact schema with concise summaries. "
                    "Do NOT invent any new evidence or artifact IDs.]"
                )
            payload: dict[str, Any] = {
                "model": self.model_id,
                "messages": [
                    {"role": "system", "content": request.system_prompt},
                    {"role": "user", "content": user_text},
                ],
                "temperature": request.temperature,
                "max_tokens": adaptive_tokens,
            }
            try:
                resp = httpx.post(
                    self.endpoint_url,
                    headers=headers,
                    json=payload,
                    timeout=self.timeout_seconds,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    choices = data.get("choices") or []
                    finish_reason = choices[0].get("finish_reason", "") if choices else ""
                    raw_text = (
                        choices[0].get("message", {}).get("content", "")
                        if choices
                        else ""
                    )
                    last_raw_text = raw_text
                    usage = data.get("usage") or {}
                    if usage:
                        has_usage = True
                        total_prompt_tokens += int(usage.get("prompt_tokens") or 0)
                        total_completion_tokens += int(usage.get("completion_tokens") or 0)
                        total_tokens_sum += int(usage.get("total_tokens") or 0)

                    parsed = extract_json_object(raw_text)
                    schema_ok, schema_err = validate_forensic_json_schema(parsed)
                    if schema_ok:
                        return InferenceResponse(
                            execution_id=request.execution_id,
                            status="COMPLETED",
                            provider=self.name,
                            model_name=self.model_id,
                            adapter_name=request.adapter_name,
                            runtime_version=self.api_version,
                            quantization="cloud-api",
                            raw_text=raw_text,
                            structured_json=parsed,
                            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            provenance=_build_provenance(
                                provider=self.name,
                                model_id=self.model_id,
                                api_version=self.api_version,
                                request=request,
                                retries=rate_limit_retries + truncation_retries,
                                rate_limit_retries=rate_limit_retries,
                                truncation_retries=truncation_retries,
                                retry_reasons=retry_reasons,
                                adaptive_max_tokens=adaptive_tokens,
                                schema_valid=True,
                                usage={
                                    "prompt_tokens": total_prompt_tokens if has_usage else None,
                                    "completion_tokens": total_completion_tokens if has_usage else None,
                                    "total_tokens": total_tokens_sum if has_usage else None,
                                },
                            ),
                        )

                    last_error = f"Schema/JSON validation failed ({finish_reason or 'unknown'}): {schema_err}"
                    if truncation_retries < 1 and attempt < self.max_retries:
                        truncation_retries += 1
                        retry_reasons.append(f"truncation_or_schema:{schema_err}")
                        time.sleep(0.25)
                        continue
                    break

                last_error = f"HTTP {resp.status_code}: {resp.text[:300]}"
                if resp.status_code not in (429, 500, 502, 503, 504):
                    break
                if attempt < self.max_retries:
                    rate_limit_retries += 1
                    retry_reasons.append(f"http_{resp.status_code}")
                    time.sleep(_retry_sleep_seconds(rate_limit_retries - 1, resp))
                    continue
            except Exception as exc:
                last_error = str(exc)
                if attempt < self.max_retries:
                    rate_limit_retries += 1
                    retry_reasons.append(f"exception:{type(exc).__name__}")
                    time.sleep(_retry_sleep_seconds(rate_limit_retries - 1))
                    continue

        return InferenceResponse(
            execution_id=request.execution_id,
            status="FAILED",
            provider=self.name,
            model_name=self.model_id,
            adapter_name=request.adapter_name,
            runtime_version=self.api_version,
            quantization="cloud-api",
            raw_text=last_raw_text,
            structured_json=None,
            failure_details=f"{self.name} request failed: {last_error}",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            provenance=_build_provenance(
                provider=self.name,
                model_id=self.model_id,
                api_version=self.api_version,
                request=request,
                retries=rate_limit_retries + truncation_retries,
                rate_limit_retries=rate_limit_retries,
                truncation_retries=truncation_retries,
                retry_reasons=retry_reasons,
                adaptive_max_tokens=adaptive_tokens,
                schema_valid=False,
                schema_error=last_error,
                usage={
                    "prompt_tokens": total_prompt_tokens if has_usage else None,
                    "completion_tokens": total_completion_tokens if has_usage else None,
                    "total_tokens": total_tokens_sum if has_usage else None,
                },
            ),
        )


class NvidiaNIMProvider(_OpenAICompatibleExternalProvider):
    name: ProviderName = "nvidia_nim"
    endpoint_url = "https://integrate.api.nvidia.com/v1/chat/completions"
    env_key_name = "NVIDIA_API_KEY"
    env_model_name = "NVIDIA_NIM_MODEL"
    default_model_id = "qwen/qwen4-35b-a3b"


class XAIGrokProvider(_OpenAICompatibleExternalProvider):
    name: ProviderName = "xai_grok"
    endpoint_url = "https://api.x.ai/v1/chat/completions"
    env_key_name = "XAI_API_KEY"
    env_model_name = "XAI_GROK_MODEL"
    default_model_id = "grok-3-mini"


class GroqProvider(_OpenAICompatibleExternalProvider):
    name: ProviderName = "groq"
    endpoint_url = "https://api.groq.com/openai/v1/chat/completions"
    env_key_name = "GROQ_API_KEY"
    env_model_name = "GROQ_MODEL"
    default_model_id = "qwen/qwen3.8-27b"
