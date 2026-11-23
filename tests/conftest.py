import atexit
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
for p_path in (ROOT, ROOT / "forensic", ROOT / "backend"):
    p = str(p_path)
    if p not in sys.path:
        sys.path.insert(0, p)

# Isolate pytest runs completely from any seeded/live application storage under ./storage
_PYTEST_ROOT = Path(tempfile.mkdtemp(prefix="sherlock_pytest_"))
os.environ.setdefault("DATABASE_URL", f"sqlite:///{(_PYTEST_ROOT / 'test.sqlite3').as_posix()}")
os.environ.setdefault("EVIDENCE_STORAGE_ROOT", str(_PYTEST_ROOT / "evidence"))
os.environ.setdefault("CASE_WORKSPACE_ROOT", str(_PYTEST_ROOT / "workspaces"))
os.environ.setdefault("REPORTS_STORAGE_ROOT", str(_PYTEST_ROOT / "reports"))
os.environ.setdefault("CHROMA_PERSIST_DIR", str(_PYTEST_ROOT / "chroma"))
os.environ.setdefault("AUDIT_LEDGER_PATH", str(_PYTEST_ROOT / "audit_ledger.jsonl"))

import pytest


@pytest.fixture(autouse=True)
def _isolate_per_test_security_env(tmp_path: Path, monkeypatch):
    """Ensure every test uses a clean per-test audit JSONL mirror and non-prod vault defaults unless overridden."""
    from app.core.config import get_settings

    ledger = tmp_path / "audit_ledger.jsonl"
    monkeypatch.setenv("AUDIT_LEDGER_PATH", str(ledger))
    monkeypatch.setenv("APP_ENV", os.environ.get("APP_ENV", "development"))
    monkeypatch.setenv("VAULT_ENCRYPTION_ENABLED", "false")
    get_settings.cache_clear()
    settings = get_settings()
    settings.audit_ledger_path = ledger
    settings.vault_encryption_enabled = False
    yield
    get_settings.cache_clear()


def _cleanup_pytest_root() -> None:
    try:
        shutil.rmtree(_PYTEST_ROOT, ignore_errors=True)
    except OSError:
        pass


atexit.register(_cleanup_pytest_root)
