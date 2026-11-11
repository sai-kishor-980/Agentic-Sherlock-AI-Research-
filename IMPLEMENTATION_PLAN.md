# Implementation Plan & Roadmap

## Phase 0 — Read-Only Discovery (Completed First)
- Inspect workspace, `prot1-main/`, `sherlock_adapters.zip`, `evidences/`, and host dependencies.
- Create `Agentic-Sherlock-AI/` sibling structure and stage `models/adapters/` cleanly without modifying original assets.
- Deliver `DISCOVERY_REPORT.md`, `EXTRACTION_INTEGRATION.md`, `MODEL_ADAPTERS.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `IMPLEMENTATION_PLAN.md`, `TESTING.md`, `IMPLEMENTATION_STATUS.md`.

## Phase 1 — Application Foundation
- Backend FastAPI app, SQLAlchemy 2.0 models, Alembic migrations, structured JSON logging, health endpoints.
- Auth (JWT + password hashing + SSO/MFA-ready schema), organization isolation, 8-role RBAC, explicit external collaborator permissions, platform-admin private-evidence isolation.
- Case management, evidence custody registry, SHA-256 verification, immutable vault + working-copy generator, audit trail.
- Frontend React/TS/Vite/Tailwind/shadcn foundation + SPHERE-inspired landing page + app shell.

## Phase 2 — Extraction Integration (`prot1-main`)
- Build `forensic/sherlock_forensic` package wrapping `prot1-main` disk (`E01`/`RAW`), PCAP/PCAPNG, Memory (Volatility 3), Email (`.eml`/`.msg`/`.mbox` + phishing header/URL/hash enrichment), EVTX, Registry, Browser, LNK, Prefetch, MFT, Jump Lists, Recycle Bin.
- Common `NormalizedArtifact` + provenance schema (`evidence_id`, `source_hash`, `source_locator`, `tool`, `version`, `timestamp`, `status`, `limitations`).
- Validate extraction against real sample artifacts (`sample.pcap`, `Application.evtx`, `Beth_Secret.lnk`, `SAM`/`SYSTEM`, `VMWARETRAY.EXE-029F476F.pf`, `CFReDS001.E01`, plus synthetic phishing `.eml`).

## Phase 3 — AI Integration & Inference Gateway
- Implement `inference/` gateway with explicit provider selection (`local_gpu`, `colab_gpu`, future `prod_gpu`), no auto-switching, full execution provenance (`ExecutionRecord`), and honest `FAILED`/`BLOCKED` error propagation when GPU endpoint is unreachable.
- Implement `models/registry/` loader and `workers/` pipeline for the 5 Domain Agents + Supervisor with strict Pydantic I/O schemas and state machine (`COMPLETED`, `INSUFFICIENT_EVIDENCE`, `NOT_IN_SCOPE`, `FAILED`, `BLOCKED`, `STALE`).

## Phase 4 — Investigation Intelligence
- Deterministic Correlation Engine (explicitly separating co-occurrence/temporal proximity from causal proof).
- Graph Engine (Neo4j Cypher persistence + NetworkX centrality/path algorithms with evidence provenance on every edge).
- Vector RAG (ChromaDB scoped by `organization_id` + `case_id` behind a Qdrant-compatible `VectorStore` interface) with retrieval traces.
- Versioned SIS engine (`SISVersion` immutable sequence, investigator challenges, diff tracking) + XAI assembly (supporting evidence, contradictions, limitations, alternative explanations; zero fabricated chain-of-thought).

## Phase 5 — Complete Forensic Application UI
- SPHERE-inspired dark charcoal + purple accent UI:
  - Marketing landing page with interactive 3D forensic intelligence visual, 5-agent overview, workflow, scenarios, XAI trust section.
  - High-density investigator workspace: Dashboard, Cases, Evidence Registry & Custody, Extraction Monitor, 5 Agent Workspaces, Supervisor Console, Timeline, Cytoscape Interactive Graph, SIS Workspace, XAI & Challenge Panel, Investigation Assistant Chat, Review/Approval Gate, Immutable Reports, Audit History.

## Phase 6 — Desktop (Tauri 2)
- `desktop/src-tauri/` Rust backend with authorized local filesystem picker/hashing/working-copy commands and SQLite local operational queue & sync engine sharing the exact React frontend.

## Phase 7 — End-to-End Validation
- Create deterministic synthetic Phishing dataset (isolated ground truth vs agent-visible `.eml`, `.pcap`, `.evtx`, `.lnk`/browser/prefetch evidence).
- Execute and test full 17-step Phishing investigation from case creation -> extraction -> agents/inference gateway -> correlation -> graph -> RAG -> SIS -> XAI -> challenge -> approval -> immutable report.
- Validate Ransomware and Unauthorized Access scenario fixtures and compute evaluation metrics (extraction accuracy, finding accuracy, timeline accuracy, relationship accuracy, unsupported conclusion rate, uncertainty handling).

