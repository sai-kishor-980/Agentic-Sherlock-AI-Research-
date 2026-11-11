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


def _cleanup_pytest_root() -> None:
    try:
        shutil.rmtree(_PYTEST_ROOT, ignore_errors=True)
    except OSError:
        pass


atexit.register(_cleanup_pytest_root)
