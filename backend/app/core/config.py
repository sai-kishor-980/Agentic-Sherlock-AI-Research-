from pathlib import Path
from functools import lru_cache
from typing import Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Agentic Sherlock AI"
    app_env: str = "development"
    api_prefix: str = "/api/v1"

    secret_key: str = Field(
        default="dev-insecure-change-me-in-production-min-32-bytes",
        min_length=16,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 120

    # Primary PostgreSQL DSN; local dev/tests may pass explicit sqlite:/// DSN
    database_url: str = Field(
        default=f"sqlite:///{(PROJECT_ROOT / 'storage' / 'agentic_sherlock.db').as_posix()}"
    )

    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "sherlock_neo4j"
    neo4j_database: str = "neo4j"

    vector_backend: str = "chromadb"
    chroma_persist_dir: Path = PROJECT_ROOT / "storage" / "chroma"
    qdrant_url: str = "http://localhost:6333"

    evidence_storage_root: Path = PROJECT_ROOT / "storage" / "evidence"
    case_workspace_root: Path = PROJECT_ROOT / "storage" / "workspaces"
    reports_storage_root: Path = PROJECT_ROOT / "storage" / "reports"
    audit_ledger_path: Path = PROJECT_ROOT / "storage" / "audit" / "audit_ledger.jsonl"

    # AES-256-GCM Envelope Encryption & Tamper-Evident Audit Ledger
    vault_encryption_enabled: Optional[bool] = None
    vault_kek_keyring_json: Optional[str] = None
    vault_active_key_id: str = "kek-v1"
    vault_master_key: Optional[str] = None
    audit_hmac_key: Optional[str] = None

    # Bounded Observation Batching
    agent_batch_size: int = Field(default=20, ge=1, le=200)
    agent_max_batches: int = Field(default=10, ge=1, le=500)

    def effective_vault_encryption_enabled(self) -> bool:
        """Opt-in in dev/CI/test; mandatory enabled in production unless explicitly disabled cleanly forbidden."""
        if self.app_env.lower() == "production":
            return True
        return bool(self.vault_encryption_enabled)

    volatility3_path: Path = PROJECT_ROOT / "forensic" / "vendor" / "volatility3"

    inference_default_provider: str = "local_gpu"
    inference_local_gpu_url: str = "http://localhost:8010"
    inference_colab_url: str = ""
    inference_colab_api_key: str = ""
    inference_prod_gpu_url: str = ""
    inference_request_timeout_seconds: int = 120

    # External LLM API Providers (opt-in; requires remote_transfer_authorized=True)
    gemini_api_key: str = ""
    google_ai_studio_model: str = "gemini-3.5-flash-lite"
    nvidia_api_key: str = ""
    nvidia_nim_model: str = "qwen/qwen4-35b-a3b"
    xai_api_key: str = ""
    xai_grok_model: str = "grok-3-mini"
    groq_api_key: str = ""
    groq_model: str = "qwen/qwen3.8-27b"

    model_adapters_root: Path = PROJECT_ROOT / "models" / "adapters"
    model_registry_path: Path = PROJECT_ROOT / "models" / "registry" / "adapters.json"
    qwen3_base_model: str = "Qwen/Qwen3-8B"
    qwen25_network_base_model: str = "unsloth/Qwen2.5-7B-Instruct-bnb-4bit"

    cors_origins: list[str] = [
        "*",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:1420",
        "tauri://localhost",
    ]


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    for d in (
        settings.evidence_storage_root,
        settings.case_workspace_root,
        settings.reports_storage_root,
        settings.chroma_persist_dir,
    ):
        Path(d).mkdir(parents=True, exist_ok=True)
    return settings

