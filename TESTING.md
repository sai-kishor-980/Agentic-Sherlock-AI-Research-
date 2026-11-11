# Testing & Validation Strategy

## 1. Test Tiers
- **`tests/unit/test_phase1_foundation.py`**: Schema validation, custody SHA-256 & read-only original preservation checks, RBAC & tenant isolation (`platform_admin` blocked from private case evidence, `external_collaborator` grant/expiry/revocation, `case_auditor` write prohibition).
- **`tests/integration/test_phase2_extraction.py`**: Real `prot1-main` extraction integration tests using real sample evidence (`evidences/sample.pcap`, `evidences/Application.evtx`, `evidences/Beth_Secret.lnk`, `evidences/SYSTEM`, `evidences/SAM`, `evidences/VMWARETRAY.EXE-029F476F.pf`, `prot1-main/CFReDS001.E01`), synthetic `.eml` enrichment, and honest `NOT_IN_SCOPE`/`FAILED` handling.
- **`tests/integration/test_phase3_4_pipeline.py`**: `InferenceGateway` honest failure on CPU-only host, `BLOCKED` enforcement when `remote_transfer_authorized=False`, HTTP `/v1/generate` protocol validation, deterministic vs causal (`EMAIL_URL_TO_NETWORK`) vs non-causal (`TEMPORAL_PROXIMITY`) correlations, ChromaDB strict cross-case/tenant isolation, SIS versioning, Investigator Challenge `409` approval lock, and `UNREVIEWED DRAFT` vs `APPROVED` ReportLab PDF generation.
- **`tests/e2e/test_scenarios_e2e.py` + `scripts/evaluate_scenarios.py`**: Full 17-step FastAPI Phishing milestone and isolated-ground-truth benchmark suite across Phishing (`phishing_sample`), Ransomware (`ransomware_sample`), and Unauthorized Access (`unauthorized_access_sample`).

## 2. Ground Truth Isolation Rule
Evaluation datasets store `expected.json` under `datasets/<scenario>/ground_truth/`, completely isolated from `datasets/<scenario>/evidence/`. Ground truth is never uploaded, registered, extracted, or indexed into RAG/SIS.

## 3. Observed Commands & Results
Run offline extraction & evaluator inside the workspace:
```bash
python -m pytest -p no:asyncio -p no:anyio Agentic-Sherlock-AI/tests/integration/test_phase2_extraction.py -v
python Agentic-Sherlock-AI/scripts/evaluate_scenarios.py
```
Run full HTTP / E2E / complete test suite (requires host loopback socket access for `TestClient` & ephemeral HTTP gateway tests):
```bash
python -m pytest -p no:asyncio -p no:anyio Agentic-Sherlock-AI/tests -v
```
Frontend TypeScript check & production build:
```bash
cd Agentic-Sherlock-AI/frontend && npm run build
```
