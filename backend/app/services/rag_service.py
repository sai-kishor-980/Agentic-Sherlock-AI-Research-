from abc import ABC, abstractmethod
import hashlib
import math
import re
from pathlib import Path
from typing import Any, Optional

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import Case, CorrelationLink, NormalizedArtifactRecord, SISVersion


_TOKEN_RE = re.compile(r"[a-z0-9_.\-:@/]+")


class OfflineForensicEmbeddingFunction(EmbeddingFunction[Documents]):
    """
    Deterministic, zero-network 256-dim signed n-gram/token hashing embedding for
    ChromaDB. Guarantees offline/air-gapped forensic indexing without external model downloads.
    """

    dim: int = 256

    def __init__(self) -> None:
        pass

    @staticmethod
    def name() -> str:
        return "sherlock_offline_hash_256"

    def get_config(self) -> dict[str, Any]:
        return {"dim": self.dim}

    @classmethod
    def build_from_config(cls, config: dict[str, Any]) -> "OfflineForensicEmbeddingFunction":
        return cls()

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        low = text.lower()
        tokens = _TOKEN_RE.findall(low)
        for tok in tokens:
            h = hashlib.sha256(tok.encode("utf-8")).digest()
            idx = int.from_bytes(h[:2], "big") % self.dim
            sign = 1.0 if (h[2] & 1) == 0 else -1.0
            vec[idx] += sign
            # Also fold domain/IP/email sub-parts for partial identifier matching
            for part in re.split(r"[.\-:@/]+", tok):
                if len(part) >= 2:
                    hp = hashlib.sha256(part.encode("utf-8")).digest()
                    ip = int.from_bytes(hp[:2], "big") % self.dim
                    sp = 1.0 if (hp[2] & 1) == 0 else -1.0
                    vec[ip] += 0.6 * sp
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def __call__(self, input: Documents) -> Embeddings:
        return [self._embed_one(doc) for doc in input]


class VectorStoreBackend(ABC):
    """Pluggable vector store abstraction (ChromaDB initial; Qdrant-ready contract)."""

    @abstractmethod
    def upsert_case_documents(
        self,
        *,
        organization_id: str,
        case_id: str,
        documents: list[dict[str, Any]],
    ) -> int:
        raise NotImplementedError

    @abstractmethod
    def query_case(
        self,
        *,
        organization_id: str,
        case_id: str,
        query_text: str,
        top_k: int = 8,
    ) -> list[dict[str, Any]]:
        raise NotImplementedError


class ChromaVectorStore(VectorStoreBackend):
    """Tenant-and-case scoped ChromaDB persistent vector store."""

    def __init__(self, persist_dir: Optional[Path] = None) -> None:
        settings = get_settings()
        self.persist_dir = Path(persist_dir or settings.chroma_persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(path=str(self.persist_dir))
        self._embed_fn = OfflineForensicEmbeddingFunction()
        self._collection = self._client.get_or_create_collection(
            name="agentic_sherlock_forensic_chunks",
            embedding_function=self._embed_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert_case_documents(
        self,
        *,
        organization_id: str,
        case_id: str,
        documents: list[dict[str, Any]],
    ) -> int:
        if not documents:
            return 0
        ids: list[str] = []
        texts: list[str] = []
        metas: list[dict[str, Any]] = []
        for doc in documents:
            ids.append(doc["id"])
            texts.append(doc["text"])
            metas.append(
                {
                    "organization_id": str(organization_id),
                    "case_id": str(case_id),
                    "evidence_id": str(doc.get("evidence_id", "")),
                    "artifact_id": str(doc.get("artifact_id", "")),
                    "source_locator": str(doc.get("source_locator", "")),
                    "chunk_kind": str(doc.get("chunk_kind", "artifact")),
                    "domain": str(doc.get("domain", "")),
                }
            )
        self._collection.upsert(ids=ids, documents=texts, metadatas=metas)
        return len(ids)

    def query_case(
        self,
        *,
        organization_id: str,
        case_id: str,
        query_text: str,
        top_k: int = 8,
    ) -> list[dict[str, Any]]:
        # Strictly filter by both organization_id AND case_id to eliminate cross-case/cross-tenant leakage
        where_filter: dict[str, Any] = {
            "$and": [
                {"organization_id": {"$eq": str(organization_id)}},
                {"case_id": {"$eq": str(case_id)}},
            ]
        }
        res = self._collection.query(
            query_texts=[query_text],
            n_results=top_k,
            where=where_filter,
        )
        ids = (res.get("ids") or [[]])[0]
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]

        hits: list[dict[str, Any]] = []
        for idx, doc_id in enumerate(ids):
            dist = float(dists[idx]) if idx < len(dists) else 1.0
            meta = metas[idx] if idx < len(metas) else {}
            hits.append(
                {
                    "chunk_id": doc_id,
                    "score": round(max(0.0, 1.0 - dist), 4),
                    "text": docs[idx] if idx < len(docs) else "",
                    "evidence_id": meta.get("evidence_id"),
                    "artifact_id": meta.get("artifact_id"),
                    "source_locator": meta.get("source_locator"),
                    "chunk_kind": meta.get("chunk_kind"),
                    "domain": meta.get("domain"),
                }
            )
        return hits


class QdrantVectorStoreStub(VectorStoreBackend):
    """Interface placeholder marking Qdrant migration compatibility without fake local execution."""

    def upsert_case_documents(self, *, organization_id: str, case_id: str, documents: list[dict[str, Any]]) -> int:
        raise NotImplementedError("Qdrant backend requires running Qdrant service and qdrant-client configuration.")

    def query_case(self, *, organization_id: str, case_id: str, query_text: str, top_k: int = 8) -> list[dict[str, Any]]:
        raise NotImplementedError("Qdrant backend requires running Qdrant service and qdrant-client configuration.")


def get_vector_store() -> VectorStoreBackend:
    settings = get_settings()
    if settings.vector_backend == "qdrant":
        return QdrantVectorStoreStub()
    return ChromaVectorStore()


def index_case_into_rag(db: Session, *, case: Case) -> dict[str, Any]:
    """Index normalized artifacts, correlation rationales, and latest SIS claims strictly scoped to case+org."""
    store = get_vector_store()
    artifacts = list(
        db.execute(
            select(NormalizedArtifactRecord).where(
                NormalizedArtifactRecord.case_id == case.id,
                NormalizedArtifactRecord.organization_id == case.organization_id,
            )
        )
        .scalars()
        .all()
    )
    docs: list[dict[str, Any]] = []
    for art in artifacts:
        docs.append(
            {
                "id": f"case-{case.id}-art-{art.id}",
                "text": (
                    f"[{art.artifact_domain}/{art.artifact_type}] {art.summary} "
                    f"source={art.source_filename} locator={art.source_locator} payload={art.payload}"
                ),
                "evidence_id": art.evidence_id,
                "artifact_id": art.id,
                "source_locator": art.source_locator,
                "chunk_kind": "normalized_artifact",
                "domain": art.artifact_domain,
            }
        )

    corrs = list(
        db.execute(select(CorrelationLink).where(CorrelationLink.case_id == case.id)).scalars().all()
    )
    for c in corrs:
        docs.append(
            {
                "id": f"case-{case.id}-corr-{c.id}",
                "text": f"Correlation {c.link_type} (causation={c.causation_established}): {c.rationale}",
                "evidence_id": ",".join(c.supporting_evidence_ids),
                "artifact_id": c.source_artifact_id,
                "source_locator": f"correlation:{c.id}",
                "chunk_kind": "correlation_link",
                "domain": "correlation",
            }
        )

    latest_sis = db.execute(
        select(SISVersion)
        .where(SISVersion.case_id == case.id)
        .order_by(SISVersion.version_number.desc())
    ).scalars().first()
    if latest_sis:
        for idx, f in enumerate(latest_sis.state_payload.get("findings", [])):
            docs.append(
                {
                    "id": f"case-{case.id}-sisv{latest_sis.version_number}-f{idx}",
                    "text": f"SIS v{latest_sis.version_number} Finding: {f.get('title')} - {f.get('statement')}",
                    "evidence_id": ",".join(f.get("supporting_evidence_ids", [])),
                    "artifact_id": ",".join(f.get("supporting_artifact_ids", [])),
                    "source_locator": f"sis:v{latest_sis.version_number}:{f.get('finding_id', idx)}",
                    "chunk_kind": "sis_finding",
                    "domain": "sis",
                }
            )

    indexed_count = store.upsert_case_documents(
        organization_id=case.organization_id,
        case_id=case.id,
        documents=docs,
    )
    return {"backend": get_settings().vector_backend, "indexed_chunks": indexed_count}


def query_case_rag(*, case: Case, query_text: str, top_k: int = 8) -> list[dict[str, Any]]:
    store = get_vector_store()
    return store.query_case(
        organization_id=case.organization_id,
        case_id=case.id,
        query_text=query_text,
        top_k=top_k,
    )
