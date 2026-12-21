from pathlib import Path
import sys
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "forensic", ROOT / "backend"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from inference.app.providers.external_apis import (  # noqa: E402
    GoogleAIStudioProvider,
    NvidiaNIMProvider,
    XAIGrokProvider,
)
from inference.app.schemas import InferenceRequest  # noqa: E402


def _make_req(provider: str, *, remote_authorized: bool) -> InferenceRequest:
    return InferenceRequest(
        execution_id="exec-test-1",
        provider=provider,  # type: ignore[arg-type]
        agent_name="test_agent",
        adapter_name="base_cybersecurity",
        system_prompt="Return strict JSON.",
        user_prompt="Analyze artifact art-1.",
        evidence_ids=["ev-1"],
        remote_transfer_authorized=remote_authorized,
    )


def test_external_providers_block_without_remote_authorization() -> None:
    for cls, pname in (
        (GoogleAIStudioProvider, "google_ai_studio"),
        (NvidiaNIMProvider, "nvidia_nim"),
        (XAIGrokProvider, "xai_grok"),
    ):
        prov = cls(api_key="dummy-key")
        resp = prov.generate(_make_req(pname, remote_authorized=False))
        assert resp.status == "BLOCKED"
        assert resp.provenance["remote_transfer_authorized"] is False


def test_external_providers_fail_honestly_without_api_key(monkeypatch) -> None:
    for env_key in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "NVIDIA_API_KEY", "XAI_API_KEY"):
        monkeypatch.delenv(env_key, raising=False)

    for cls, pname in (
        (GoogleAIStudioProvider, "google_ai_studio"),
        (NvidiaNIMProvider, "nvidia_nim"),
        (XAIGrokProvider, "xai_grok"),
    ):
        prov = cls(api_key="")
        resp = prov.generate(_make_req(pname, remote_authorized=True))
        assert resp.status == "FAILED"
        assert "not configured" in (resp.failure_details or "")


def test_google_ai_studio_parses_json_and_records_provenance() -> None:
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {"text": '```json\n{"findings": [{"summary": "DNS hit", "artifact_ids": ["art-1"]}]}\n```'}
                    ]
                }
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 42,
            "candidatesTokenCount": 18,
            "totalTokenCount": 60,
        },
    }
    with patch("inference.app.providers.external_apis.httpx.post", return_value=mock_resp):
        prov = GoogleAIStudioProvider(api_key="test-key", model_id="gemini-2.5-flash")
        resp = prov.generate(_make_req("google_ai_studio", remote_authorized=True))

    assert resp.status == "COMPLETED"
    assert resp.model_name == "gemini-2.5-flash"
    assert resp.structured_json == {"findings": [{"summary": "DNS hit", "artifact_ids": ["art-1"]}]}
    assert resp.provenance["prompt_tokens"] == 42
    assert resp.provenance["completion_tokens"] == 18
    assert resp.provenance["retries"] == 0
    assert len(resp.provenance["system_prompt_sha256"]) == 64


def test_openai_compatible_external_providers_record_provenance() -> None:
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "choices": [{"message": {"content": '{"findings": []}'}}],
        "usage": {"prompt_tokens": 25, "completion_tokens": 10, "total_tokens": 35},
    }
    with patch("inference.app.providers.external_apis.httpx.post", return_value=mock_resp):
        nvidia = NvidiaNIMProvider(api_key="nv-key", model_id="meta/llama-3.1-70b-instruct")
        r1 = nvidia.generate(_make_req("nvidia_nim", remote_authorized=True))
        grok = XAIGrokProvider(api_key="xai-key", model_id="grok-3-mini")
        r2 = grok.generate(_make_req("xai_grok", remote_authorized=True))

    assert r1.status == "COMPLETED" and r1.model_name == "meta/llama-3.1-70b-instruct"
    assert r1.provenance["total_tokens"] == 35
    assert r2.status == "COMPLETED" and r2.model_name == "grok-3-mini"
    assert r2.provenance["total_tokens"] == 35


def test_nmi_architecture_scoring_and_strict_integrity() -> None:
    from inference.app.schemas import InferenceResponse
    from scripts.run_nmi_benchmark import (
        _aggregate_architecture_summary,
        _finalize_arch_run,
        _score_structured_findings,
    )

    scored = _score_structured_findings(
        findings=[
            {"summary": "Hit 203.0.113.77", "artifact_ids": ["art-1"]},
            {"summary": "Hallucinated claim", "artifact_ids": ["fake-id"]},
        ],
        unknowns=["memory telemetry missing"],
        valid_artifact_ids={"art-1"},
        expected_indicators=["203.0.113.77", "mfa_sync_launcher.vbs"],
        negative_distractors=["10.0.0.1"],
        expected_missing_domains=["memory", "registry"],
    )
    assert scored["gamma_ref"] == 0.5
    assert scored["gamma_unsup"] == 0.5
    assert scored["recall"] == 0.5
    assert scored["precision"] == 1.0
    assert scored["abstention_accuracy"] == 0.5

    # Unparsed response must count as json_valid=False with 0 findings
    failed_resp = InferenceResponse(
        execution_id="e1",
        status="COMPLETED",
        provider="google_ai_studio",
        model_name="gemini-3.5-flash-lite",
        adapter_name="base_cybersecurity",
        runtime_version="v1beta",
        quantization="cloud-api",
        raw_text="203.0.113.77 unclosed json {",
        structured_json=None,
    )
    run_rec = _finalize_arch_run(
        architecture="single_agent_rag",
        scenario="phishing_sample",
        trial=1,
        responses=[failed_resp],
        latency_ms=100.0,
        valid_ids={"art-1"},
        expected_inds=["203.0.113.77"],
        neg_inds=[],
        expected_missing_domains=["memory"],
    )
    assert run_rec["json_valid"] is False
    assert run_rec["total_claims"] == 0
    assert run_rec["recall"] == 0.0

    summary = _aggregate_architecture_summary([run_rec])
    assert summary["single_agent_rag"]["end_to_end_complete_runs"] == 0
    assert summary["single_agent_rag"]["failed_or_unparsed_runs"] == 1


def test_stage51_schema_validation_truncation_recovery_and_partial_failure() -> None:
    from inference.app.providers.base import validate_forensic_json_schema
    from inference.app.schemas import InferenceResponse
    from scripts.run_nmi_benchmark import _finalize_arch_run

    ok, err = validate_forensic_json_schema({"findings": [{"summary": "", "artifact_ids": ["a1"]}]})
    assert not ok and "summary" in (err or "")
    ok2, _ = validate_forensic_json_schema({"findings": [{"summary": "ok", "artifact_ids": ["a1"]}], "unknowns": []})
    assert ok2

    # Truncation on attempt 1 -> concise valid retry on attempt 2
    trunc_resp = MagicMock()
    trunc_resp.status_code = 200
    trunc_resp.json.return_value = {
        "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"findings": ['}]}}],
        "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 1200, "totalTokenCount": 1250},
    }
    valid_resp = MagicMock()
    valid_resp.status_code = 200
    valid_resp.json.return_value = {
        "candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"findings": [{"summary": "Hit", "artifact_ids": ["art-1"]}], "unknowns": []}'}]}}],
        "usageMetadata": {"promptTokenCount": 60, "candidatesTokenCount": 30, "totalTokenCount": 90},
    }
    with patch("inference.app.providers.external_apis.httpx.post", side_effect=[trunc_resp, valid_resp]):
        prov = GoogleAIStudioProvider(api_key="test-key", model_id="gemini-3.5-flash-lite")
        resp = prov.generate(_make_req("google_ai_studio", remote_authorized=True))

    assert resp.status == "COMPLETED"
    assert resp.provenance["truncation_retries"] == 1
    assert resp.provenance["total_tokens"] == 1340
    assert resp.provenance["schema_valid"] is True

    # Partial failure: 1 domain succeeds, 1 domain fails -> usable_output=True, partial_failure=True
    good = InferenceResponse(
        execution_id="e-ok",
        status="COMPLETED",
        provider="google_ai_studio",
        model_name="gemini-3.5-flash-lite",
        adapter_name="network",
        runtime_version="v1beta",
        quantization="cloud-api",
        structured_json={"findings": [{"summary": "203.0.113.77", "artifact_ids": ["art-1"]}], "unknowns": []},
        provenance={"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "retries": 0},
    )
    bad = InferenceResponse(
        execution_id="e-bad",
        status="FAILED",
        provider="google_ai_studio",
        model_name="gemini-3.5-flash-lite",
        adapter_name="logs",
        runtime_version="v1beta",
        quantization="cloud-api",
        failure_details="HTTP 429 rate limit",
        provenance={"prompt_tokens": 10, "completion_tokens": 0, "total_tokens": 10, "retries": 3, "rate_limit_retries": 3},
    )
    partial_run = _finalize_arch_run(
        architecture="hmacfr",
        scenario="phishing_sample",
        trial=1,
        responses=[good, bad],
        agent_labels=["network_agent", "logs_agent"],
        latency_ms=500.0,
        valid_ids={"art-1"},
        expected_inds=["203.0.113.77"],
        neg_inds=[],
        expected_missing_domains=["logs_agent"],
    )
    assert partial_run["usable_output"] is True
    assert partial_run["partial_failure"] is True
    assert partial_run["json_valid"] is False
    assert partial_run["failed_agents"] == ["logs_agent"]
    assert partial_run["recall"] == 1.0
