# Incident Recovery & Vault Cryptography Runbook

## 1. Tamper-Evident Audit Ledger Recovery (`TAMPER_DETECTED` / HTTP 423)

When `GET /api/v1/audit/verify` or `python scripts/verify_audit.py` reports `TAMPER_DETECTED`, sensitive custody, governance, SIS approval, and reporting mutations automatically fail closed with **HTTP 423 Locked** (`error: "TAMPER_DETECTED"`). Safe read-only forensic inspection (`GET` endpoints across cases, evidence, artifacts, timeline, graph, SIS, reports, and audit verification) remains available so investigators and auditors can investigate without destroying state.

### Distinguish Crash Tail vs. Mid-Chain Tampering
1. Run verification CLI:
   ```bash
   python scripts/verify_audit.py --org-id <ORGANIZATION_ID>
   ```
2. **Case A — Crash Tail / Lagging Mirror (`MIRROR_LAGGING_RECOVERABLE` or `RECOVERABLE_TRAILING_CRASH_TAIL`)**:
   - Caused by process termination after PostgreSQL/SQLite DB commit before `flush + fsync` completed on `storage/audit/audit_ledger.jsonl`.
   - Reconcile safely via Admin API (`POST /api/v1/audit/reconcile`) or CLI:
     ```bash
     python scripts/verify_audit.py --org-id <ORGANIZATION_ID> --reconcile
     ```
   - Never masks mid-chain discrepancies (`--reconcile` aborts with exit status / HTTP 409 if mid-chain tampering exists).

3. **Case B — Mid-Chain Discrepancy (`TAMPER_DETECTED`)**:
   - Do **not** overwrite `storage/audit/audit_ledger.jsonl` or truncate `audit_logs` in place.
   - Preserve a read-only forensic copy of both the database snapshot and `audit_ledger.jsonl`.
   - Inspect `mismatch_details` returned by `/api/v1/audit/verify` to identify the altered `sequence_number`, `audit_id`, and discrepancy source (`db`, `jsonl_mirror`, or `cross_check`).
   - Restore the database and mirror from the latest cryptographically verified backup prior to the first compromised `sequence_number`, verify `AUDIT_HMAC_KEY` integrity, and re-run `python scripts/verify_audit.py` until status returns `INTACT`.

---

## 2. AES-256-GCM Envelope Vault & KEK Rotation

- Encryption is **opt-in in development/CI** (`VAULT_ENCRYPTION_ENABLED=false`) and **mandatory fail-closed in production** (`APP_ENV=production`).
- Every key in `VAULT_KEK_KEYRING_JSON` and `AUDIT_HMAC_KEY` **must decode via base64/base64url or 64-character hex to exactly 32 raw bytes (256 bits)**.
- Generate a valid 256-bit base64url key:
  ```bash
  python -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
  ```

### Zero-Downtime KEK Rotation
1. Keep the prior KEK inside `VAULT_KEK_KEYRING_JSON` while adding the new KEK version (`kek-v2`) and setting `VAULT_ACTIVE_KEY_ID=kek-v2`:
   ```json
   {"kek-v1":"<old_32B_key>","kek-v2":"<new_32B_key>"}
   ```
2. Trigger re-wrapping of existing DEKs via `POST /api/v1/vault/rotate-key` (`{"target_key_id": "kek-v2"}`) as Org Admin.
3. Verify custody status via `GET /api/v1/vault/status` and `POST /api/v1/cases/{case_id}/evidence/{ev_id}/verify` (confirms both ciphertext SHA-256 + decrypted plaintext SHA-256 pass cleanly under `kek-v2`).
4. Only after zero evidence items reference `kek-v1` may `kek-v1` be retired from `VAULT_KEK_KEYRING_JSON`.

