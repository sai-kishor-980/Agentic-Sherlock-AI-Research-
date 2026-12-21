# Agentic Sherlock AI

**Research Framework:** H-MACFR — *Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework*  
**Motto:** *From Evidence to Explanation — AI-Assisted Digital Crime Reconstruction.*

Agentic Sherlock AI is an AI-assisted Digital Forensic Investigation and Cyber Attack Reconstruction Platform designed to reconstruct digital incidents from heterogeneous forensic evidence with strict custody preservation, deterministic extraction, evidence-grounded multi-agent reasoning, versioned Structured Investigation State (SIS), and Explainable AI (XAI).

It is **not** a SIEM, IDS, real-time threat detector, generic malware classifier, or generic cybersecurity chatbot. Every conclusion must trace back to verifiable forensic artifacts, source offsets/record identifiers, and explicit limitations or alternative hypotheses.

---

## Core Architecture

- **Web & Desktop Workspace:** React + TypeScript + Vite + Tailwind CSS + Radix/shadcn UI + Cytoscape.js, packaged with Tauri 2 for native local evidence handling and SQLite synchronization.
- **Modular Backend:** Python + FastAPI + SQLAlchemy + Alembic + PostgreSQL (with tenant/organization isolation and RBAC), persistent background job execution, and SSE/WebSocket updates.
- **Forensic Extraction Core (`forensic/`):** Cleanly integrates and normalizes the validated extractors and analyzers from `prot1-main/` (Disk E01/RAW via `pytsk3`/`pyewf`, Volatility 3 memory forensics, Scapy PCAP/PCAPNG, EVTX, Windows Registry, LNK, Prefetch, MFT, Jump Lists, Recycle Bin, Browsers, and Email `.eml`/`.msg`/`.mbox`) with immutable working copies and full provenance envelopes.
- **Dedicated Inference Gateway (`inference/`):** Provider-isolated runtime supporting Local RTX 4090 GPU and Google Colab GPU (and future Dedicated Production GPU) without silent provider switching or fabricated fallback outputs.
- **Investigation Intelligence:** Deterministic cross-artifact correlation, Neo4j + NetworkX investigation graph, tenant/case-scoped ChromaDB vector retrieval (Qdrant-compatible abstraction), versioned SIS, and XAI evidence-reference panels.

---

## Documentation Index

- [Discovery Report](docs/DISCOVERY_REPORT.md) — Phase 0 workspace, asset, and environment audit
- [Architecture](ARCHITECTURE.md) — End-to-end system architecture and data flows
- [Implementation Plan](IMPLEMENTATION_PLAN.md) — Phased delivery roadmap (Phases 0–7)
- [Decisions](DECISIONS.md) — Architectural and engineering decision records
- [Extraction Integration](EXTRACTION_INTEGRATION.md) — `prot1-main` audit, reuse map, gaps, and normalization contract
- [Model Adapters](MODEL_ADAPTERS.md) — `sherlock_adapters.zip` compatibility audit and base-model routing
- [Testing](TESTING.md) — Test strategy, scenarios, and forensic accuracy metrics
- [Implementation Status](IMPLEMENTATION_STATUS.md) — Live phase-by-phase verification tracker

---

## Reproducing the *Nature Machine Intelligence* Evaluation

### 1. Environment & Dependencies
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r backend/requirements.txt
pip install pytest httpx pydantic-settings
```

### 2. Regression Suite
```bash
pytest tests -q
# Expected: 44 passed, 1 skipped
```

### 3. Deterministic Baseline & Ablation Benchmarks (No API Key Required)
```bash
python scripts/evaluate_scenarios.py
python scripts/run_ablation_experiments.py
python scripts/run_nmi_benchmark.py --mode robustness --output reports/nmi_robustness_smoke.json
```

### 4. External LLM Benchmarks (Requires User API Keys)
Set environment variables in `.env` (never commit `.env`):
```env
GEMINI_API_KEY=your_key
NVIDIA_API_KEY=your_key
GROQ_API_KEY=your_key
```
Then run:
```bash
python scripts/run_nmi_benchmark.py --mode architectures --providers google_ai_studio --trials 3 --remote-authorized --output reports/nmi_architecture_comparison_v2.json
python scripts/run_nmi_benchmark.py --mode models --providers google_ai_studio nvidia_nim groq --remote-authorized --output reports/nmi_model_comparison.json
python scripts/run_nmi_phase2_suite.py
```

### 5. Supplementary LoRA Adapter Checkpoints (~577 MB)
The six PEFT LoRA `.safetensors` checkpoints (`models/adapters/*`) are **supplementary model-adaptation artifacts** (documented in `MODEL_ADAPTER_VERIFICATION.md` and `notebooks/`) and are **not required** to reproduce the deterministic core or external-API results above. Because `disk/adapter_model.safetensors` (166.56 MB) exceeds GitHub's 100 MB per-file limit, the binary weights are excluded from Git history and distributed via the versioned **GitHub Release / Zenodo archive** (keeping `adapter_config.json`, `tokenizer*.json`, and `V7_T4_TRAINING_SUMMARY.json` in Git).

