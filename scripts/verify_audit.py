"""CLI verification and recovery tool for the Agentic Sherlock AI tamper-evident audit ledger."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.db.session import SessionLocal  # noqa: E402
from app.services.audit_service import reconcile_audit_mirror, verify_audit_chain  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify or reconcile Agentic Sherlock AI audit ledger.")
    parser.add_argument("--org-id", default=None, help="Verify only a specific organization ID.")
    parser.add_argument("--no-jsonl", action="store_true", help="Verify DB chain only without cross-checking JSONL mirror.")
    parser.add_argument("--reconcile", action="store_true", help="Reconcile lagging PENDING_MIRROR rows or incomplete trailing crash lines.")
    args = parser.parse_args()

    with SessionLocal() as db:
        if args.reconcile:
            out = reconcile_audit_mirror(db, organization_id=args.org_id)
            print(json.dumps(out, indent=2, default=str))
            return 0 if out["post_reconcile_status"]["status"] == "INTACT" else 2

        res = verify_audit_chain(
            db,
            organization_id=args.org_id,
            check_ledger_file=not args.no_jsonl,
        )
        print(json.dumps(res, indent=2, default=str))
        return 0 if res["status"] in ("INTACT",) else (3 if res["status"] == "TAMPER_DETECTED" else 1)


if __name__ == "__main__":
    raise SystemExit(main())

