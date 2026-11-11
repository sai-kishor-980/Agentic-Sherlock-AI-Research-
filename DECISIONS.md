# Architectural & Engineering Decisions

## ADR-001: Preserve Original Assets & Build Clean Sibling Repository
- **Decision:** Keep `../prot1-main/` and `../sherlock_adapters.zip` completely unmodified; place all new architecture inside `Agentic-Sherlock-AI/`.
- **Rationale:** Ensures forensic reproducibility of source baselines and satisfies strict non-destructive requirements.

## ADR-002: Modular Package Integration of `prot1-main` Extractors
- **Decision:** Adapt `prot1-main` parsers into `Agentic-Sherlock-AI/forensic/sherlock_forensic/` with clean Python packaging rather than invoking `../prot1-main/` via relative `sys.path` or undocumented parent paths. Preserve `tools/volatility3/LICENSE.txt` (VSL v1.0) and original author/module docstrings.
- **Rationale:** Removes fragile `cwd` / `sys.path` dependencies, standardizes error propagation, and enforces common provenance envelopes across every extracted artifact.

## ADR-003: Split Base-Model Adapter Registry (`Qwen/Qwen3-8B` + `unsloth/Qwen2.5-7B-Instruct-bnb-4bit`)
- **Decision:** Model the exact base model per adapter in `models/registry/adapters.json` and route inference requests by `(provider, base_model, adapter_name)`. Disclose explicitly that `sherlock_adapters.zip` has no dedicated `supervisor` adapter and map `base_cybersecurity` (`Qwen/Qwen3-8B`) transparently.
- **Rationale:** `network` (`Qwen2.5-7B`, hidden dim `3584`) cannot load onto `Qwen3-8B` (`4096`). Honesty prevents silent runtime crashes or misattributed model behavior.

## ADR-004: Strict Non-Fabrication & No Auto-Provider Switching
- **Decision:** If the selected inference provider (`local_gpu` or `colab_gpu`) is offline or fails, mark agent/supervisor runs `FAILED` or `BLOCKED` and preserve deterministic extraction, hashing, and deterministic correlation without inventing AI findings or switching providers silently.
- **Rationale:** Digital forensics requires chain-of-custody fidelity and deterministic reproducibility; fabricated or silently switched outputs invalidate evidentiary trust.

## ADR-005: Correlation vs. Causation Guard
- **Decision:** The deterministic correlation engine classifies links as `TEMPORAL_PROXIMITY`, `SHARED_INDICATOR`, `PROCESS_LINEAGE`, `NETWORK_RESOLUTION`, etc., with explicit `causation_established: bool` (default `False` for temporal proximity alone).
- **Rationale:** Prevents temporal coincidence from being misrepresented as proven attack causation.

## ADR-006: Authoritative PostgreSQL + Explicit Test/Local Fallback Policy
- **Decision:** Target PostgreSQL (`postgresql+asyncpg`) as the authoritative backend store via SQLAlchemy 2.0 + Alembic migrations, with Neo4j (Bolt) for persistent investigation graphs and ChromaDB for vector RAG (behind a Qdrant-ready `VectorStore` interface). Support explicit `SQLite` test database URLs only for automated CI/local unit tests and Tauri desktop offline cache, never disguising SQLite as production DB.
- **Rationale:** Ensures true relational constraints, migrations, and isolated test execution even when local Postgres/Neo4j services are stopped.

