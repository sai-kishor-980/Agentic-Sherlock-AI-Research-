# Agentic Sherlock AI — System Architecture

**Framework:** H-MACFR (Hierarchical Multi-Agent Cognitive Forensic Reconstruction Framework)  
**Design Principle:** Evidence-grounded reconstruction with deterministic foundations, strict custody isolation, non-fabricating AI execution, and human-in-the-loop approval.

---

## 1. Architectural Overview

```text
+------------------------------------------------------------------------------+
|                      PRESENTATION & DESKTOP LAYER                            |
|  Web App (React + TS + Vite + Tailwind + shadcn/ui + Cytoscape.js)           |
|  Desktop App (Tauri 2 wrapping Web UI + Authorized Local FS + SQLite Cache)  |
+--------------------------------------+---------------------------------------+
                                       | HTTPS / REST + SSE / WebSocket
+--------------------------------------v---------------------------------------+
|                       APPLICATION API (FastAPI)                              |
|  Auth & Tenant/Case RBAC  | Case & Custody Registry | Job & Gate Controller  |
|  SIS Versioning Engine    | XAI & Challenge Service | Report Snapshot Engine |
+--------+-----------------------------+--------------------------+------------+
         |                             |                          |
         v                             v                          v
+------------------+     +---------------------------+   +---------------------+
| FORENSIC WORKERS |     | INVESTIGATION INTELLIGENCE|   | INFERENCE GATEWAY   |
| (workers/ +      |     | - Correlation Engine      |   | - Local RTX 4090    |
|  forensic/)      |     | - Neo4j + NetworkX Graph  |   | - Google Colab GPU  |
| - Working Copies |     | - ChromaDB (Qdrant-ready) |   | - Prod GPU (future) |
| - SHA-256 Verify |     | - Scoped RAG Retrieval    |   | - Strict No-Switch  |
| - prot1-main Core|     | - H-MACFR 5 Agents + Sup. |   | - Adapter Registry  |
+--------+---------+     +-------------+-------------+   +----------+----------+
         |                             |                            |
         +-----------------------------+----------------------------+
                                       |
                   +-------------------v-------------------+
                   |          PERSISTENCE LAYER            |
                   |  PostgreSQL (Authoritative State/SIS) |
                   |  Neo4j (Persistent Knowledge Graph)   |
                   |  ChromaDB (Tenant/Case Scoped RAG)    |
                   |  Immutable Evidence Vault + Workspaces|
                   +---------------------------------------+
```

---

## 2. H-MACFR Five-Agent + Supervisor Hierarchy

1. **Network Analysis Agent** (`adapter: network` on `unsloth/Qwen2.5-7B-Instruct-bnb-4bit`) — PCAP/PCAPNG DNS queries, DGA entropy, HTTP requests, TLS SNI, IP stats, carved payloads, network connections.
2. **Memory Analysis Agent** (`adapter: memory` on `Qwen/Qwen3-8B`) — Volatility 3 process lists/trees, cmdlines, DLLs/modules, VAD/malfind, sessions/SIDs/privileges, services, handles.
3. **Disk Forensics Agent** (`adapter: disk` on `Qwen/Qwen3-8B`) — Filesystem timeline metadata, `$MFT`, Prefetch, LNK, Jump Lists, Recycle Bin `$I`/`$R`, Browser artifacts, and Phishing Email `.eml`/`.msg`/`.mbox` extractions.
4. **Log Analysis Agent** (`adapter: logs` on `Qwen/Qwen3-8B`) — EVTX logons (`4624/4625/4672/4634`), process creations (`4688`/Sysmon `1`), services (`7045`), PowerShell (`4104`), RDP (`21/22/25`).
5. **Registry Analysis Agent** (`adapter: registry` on `Qwen/Qwen3-8B`) — `SOFTWARE`, `SYSTEM`, `NTUSER.DAT` installed software, USB history, Run/RunOnce persistence, RecentDocs.
6. **Supervisor Agent** (`adapter: base_cybersecurity` on `Qwen/Qwen3-8B` + deterministic correlation/gating) — Schedules applicable agents per available evidence, marks absent domains `NOT_IN_SCOPE` or `INSUFFICIENT_EVIDENCE`, detects contradictions, merges deterministic correlations, drives versioned SIS updates, and refuses to fabricate missing agent outputs.

---

## 3. End-to-End Investigation State Machine & Gates

```text
Case Created
  -> Evidence Registered (SHA-256 computed, immutable vault copy written)
  -> Examination Authorized (explicit remote transfer & processing scope recorded)
  -> Working Copy Verified & Format Validated
  -> Deterministic Artifact Extraction (prot1-main core + provenance envelopes)
  -> Parallel Domain Agents (Network, Memory, Disk, Logs, Registry)
  -> Supervisor Coordination & Deterministic Correlation (non-causal temporal guard)
  -> Neo4j + NetworkX Graph Construction & ChromaDB Tenant-Scoped Indexing
  -> RAG + Evidence-Grounded LLM Synthesis -> Versioned SIS Update + XAI Trace
  -> Investigator Challenge / Review -> Role-Authorized Approval (Immutable Snapshot)
  -> Immutable Report Generation (JSON / HTML / PDF)
```

Strict execution states (never conflated):
- `COMPLETED`
- `INSUFFICIENT_EVIDENCE`
- `NOT_IN_SCOPE`
- `FAILED`
- `BLOCKED`
- `STALE`

---

## 4. Security, Custody & Tenant Isolation

- **RBAC Roles:** `platform_admin`, `org_admin`, `lead_investigator`, `investigator`, `forensic_analyst`, `reviewer`, `case_auditor`, `external_collaborator`.
- **Tenant Isolation:** Every database entity (`Case`, `EvidenceItem`, `Job`, `Artifact`, `SISVersion`, `AuditEvent`, `ReportSnapshot`) is scoped by `organization_id`. `platform_admin` is restricted to platform operations and **denied** automatic access to private case evidence (`403 Forbidden` unless explicitly granted case membership by the org/case lead).
- **Custody & Remote Transfer Guard:** Original evidence files are read-only at registration; remote inference receives only explicitly authorized extracted artifact summaries/context (`remote_transfer_authorized = true`), never raw disk/memory evidence dumps.
- **SSO/MFA Ready:** User identity records separate `auth_provider` (`local`, `oidc`, `saml`) and `mfa_enabled` / `mfa_verified_at` metadata.

