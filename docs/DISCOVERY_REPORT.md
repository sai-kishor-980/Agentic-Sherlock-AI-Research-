# Phase 0 — Read-Only Discovery Report

**Product:** Agentic Sherlock AI (H-MACFR)  
**Discovery Date:** 2026-11-11  
**Scope:** Read-only inspection of parent workspace, `prot1-main/`, `sherlock_adapters.zip`, `evidences/`, and local toolchain/runtime environment.

---

## 1. Repository & Workspace Inventory

Workspace root inspected: `c:\Users\saiki\Desktop\BTECH\ForensicAI\project\`

| Asset | Kind | Observed Role & Status | Action Policy |
|---|---|---|---|
| `prot1-main/` | Directory (Git repo: commits `e52dade`, `80c6eb3`) | Existing forensic artifact extraction project (`artifact_extraction/`, `tools/volatility3/`, sample `2018-02-23_win13.pcap`, `CFReDS001.E01`, `zeus.vmem/`, `output/cases/`) | **Preserved untouched.** Reused through clean Python package integration/adapters in `Agentic-Sherlock-AI/forensic/` without hardcoding external parent paths. |
| `sherlock_adapters.zip` | Archive (`574,493,539` bytes) | Contains 6 PEFT LoRA adapter directories (`base_cybersecurity`, `disk`, `logs`, `memory`, `network`, `registry`) | **Preserved untouched.** Staged read-only into `Agentic-Sherlock-AI/models/adapters/`. |
| `evidences/` | Directory | Real binary forensic test artifacts (`sample.pcap`, `capture1.pcap`, `2018-02-23_win13.pcap`, `CFReDS001.E01`, `2020JimmyWilson.E01`, `Application.evtx`, `Beth_Secret.lnk`, `SAM`, `SYSTEM`, `VMWARETRAY.EXE-029F476F.pf`, `Triage-Memory.mem`, `sample.raw`, `memory_dump.raw.enc`) plus `processeed/` scripts/JSONs | **Preserved untouched.** Used as read-only validation fixtures (copied into isolated case custody during tests). |
| `sherf/` | Sibling directory | Pre-existing prototype workspace present on disk | Out of scope for modification or direct reuse; `Agentic-Sherlock-AI/` is built fresh from `prot1-main/` and `sherlock_adapters.zip`. |
| `Agentic-Sherlock-AI/` | **New target directory** | Fresh, modular platform initialized alongside `prot1-main/` and `sherlock_adapters.zip` | All new application code, docs, tests, and staged adapters reside strictly here. |

---

## 2. Summary of Asset Audits

- **Forensic Extraction Reuse (`prot1-main/`):** Complete inspection recorded in [EXTRACTION_INTEGRATION.md](../EXTRACTION_INTEGRATION.md). Real extractors exist for Disk images (RAW + E01 via `pytsk3` + `pyewf`), Memory (`tools/volatility3`), PCAP/PCAPNG (`scapy`), Email (`.eml`/`.msg`/`.mbox` + `.zip`), EVTX (`python-evtx`), Registry (`regipy`), Browsers (`sqlite3`), LNK (`LnkParse3`), Prefetch (native binary parser), MFT (lightweight record/signature counter), Jump Lists (`olefile`), and Recycle Bin (`$I`/`$R` native parser). Key gaps requiring clean wrapper/adapter hardening are documented honestly.
- **Model Adapters (`sherlock_adapters.zip`):** Complete inspection recorded in [MODEL_ADAPTERS.md](../MODEL_ADAPTERS.md). Verified 6 LoRA adapters across **two distinct base models**: `unsloth/Qwen2.5-7B-Instruct-bnb-4bit` (`network`) and `Qwen/Qwen3-8B` (`disk`, `logs`, `memory`, `registry`, `base_cybersecurity`). No dedicated `supervisor` adapter exists in the archive.

---

## 3. Dependency & Host Environment Assessment

Verified directly on the Windows workstation (`2026-11-11`):

| Component | Observed State | Compatibility Impact & Remediation |
|---|---|---|
| **Python** | `3.12.6` | Compatible with FastAPI (`0.141.1`), SQLAlchemy (`2.0.52`), Alembic (`1.16.2`), Pydantic (`2.13.4`). |
| **Forensic Libraries** | `pytsk3`, `libewf-python` (`pyewf`), `regipy 6.3.0`, `python-evtx 0.8.1`, `LnkParse3 1.6.0`, `extract-msg 0.56.1`, `scapy 2.7.0`, `olefile 0.47`, `beautifulsoup4 4.13.4`, `lxml 6.0.2` installed | Core `prot1-main` extraction runs natively. `pyprefetch` is not installed, but `prot1-main`'s `PrefetchAnalyzer` parses uncompressed `.pf` files without it. |
| **Graph & Vector Libraries** | `neo4j 6.4.1`, `networkx 3.5`, `chromadb 1.5.9` installed | NetworkX and embedded ChromaDB run locally immediately; Neo4j Bolt requires an external/Docker Neo4j instance (configured with clean connection health checks and honest degraded-state reporting when Neo4j is offline). |
| **PostgreSQL** | `C:\Program Files\PostgreSQL\16` present; `psql` not on `PATH` and port `5432` not currently listening | Docker compose manifests in `infrastructure/` will provide reproducible PostgreSQL 16 + Neo4j 5 services; unit/integration tests and local development support explicit SQLAlchemy async DB config (PostgreSQL primary; explicit SQLite test harness for sandboxed CI). |
| **Node.js / npm** | `v22.18.0` / `npm 10.9.3` | Ready for React + TypeScript + Vite + Tailwind + shadcn/ui frontend build. |
| **Rust / Cargo / Tauri CLI** | `cargo` / `rustc` / `tauri` not installed on current `PATH` | Tauri 2 desktop crate (`desktop/src-tauri/`) will be cleanly authored with Rust source, Cargo manifest, capabilities, and SQLite sync commands, with honest verification status noting Rust toolchain is required to compile the native binary. |
| **GPU / ML Runtime** | `torch 2.13.0+cpu` (`cuda: False`); `nvidia-smi` absent; `transformers`, `peft`, `bitsandbytes`, `accelerate`, `safetensors` not installed in host Python | Local RTX 4090 inference cannot execute directly on this CPU-only Python environment. Inference service (`inference/`) supports real HuggingFace/PEFT loading when CUDA dependencies are installed on the RTX 4090 / Google Colab GPU host, and accurately marks jobs `FAILED` or `BLOCKED` (never fabricating mock AI reasoning) when no inference provider is reachable. |
| **Docker** | `Docker 29.7.2` binary installed; `.docker/config.json` read permission blocked inside sandbox | Infrastructure compose files provided for host execution outside sandbox. |

---

## 4. Target Directory Structure

```text
Agentic-Sherlock-AI/
├── backend/                 # Modular FastAPI API, auth/RBAC, cases, custody, SIS, XAI, reports
├── frontend/                # SPHERE-inspired marketing site + dense forensic React/TS dashboard
├── desktop/                 # Tauri 2 native wrapper, filesystem authorization, SQLite sync
├── inference/               # Dedicated Inference Gateway (Local 4090 GPU & Colab GPU bridges)
├── workers/                 # Persistent background extraction & H-MACFR orchestration workers
├── forensic/                # Clean reusable extraction core adapted from prot1-main + schemas
├── models/                  # Staged LoRA adapters (weights gitignored) + adapter registry
├── datasets/                # Synthetic & public validation datasets (ground truth isolated)
├── tests/                   # Unit, integration, and end-to-end phishing/scenario tests
├── scripts/                 # Seeding, adapter staging, DB init, and evaluation scripts
├── docs/                    # Discovery report, API contracts, runbooks
├── infrastructure/          # Docker Compose (Postgres, Neo4j, Chroma, API, Workers)
├── .env.example
├── .gitignore
├── README.md
├── ARCHITECTURE.md
├── IMPLEMENTATION_PLAN.md
├── DECISIONS.md
├── EXTRACTION_INTEGRATION.md
├── MODEL_ADAPTERS.md
├── TESTING.md
└── IMPLEMENTATION_STATUS.md
```

