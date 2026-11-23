"""Cryptographic helpers for AES-256-GCM envelope vault encryption and strict 256-bit key validation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VAULT_MAGIC = b"SHRLKENC"
VAULT_VERSION = 1
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming envelope chunks


class VaultConfigurationError(RuntimeError):
    """Raised when vault or cryptographic configuration is missing or insecure."""


class VaultIntegrityError(RuntimeError):
    """Raised when ciphertext, wrapped DEK, HMAC, or decrypted plaintext fails integrity checks."""


def decode_256bit_key_material(raw_value: Optional[str], *, label: str = "key") -> bytes:
    """Strictly decode a 256-bit (32-byte) key from base64/base64url or 64-char hex.

    A naive 32-character ASCII check is explicitly rejected: unencoded 32-char UTF-8 strings
    will fail decoding or produce != 32 bytes unless legitimately 32 hex pairs (16 bytes) or
    base64url (24 bytes), both of which are rejected here because len(decoded) != 32.
    """
    if not raw_value or not isinstance(raw_value, str):
        raise VaultConfigurationError(f"Missing required 256-bit key material for {label}.")

    candidate = raw_value.strip()
    if not candidate:
        raise VaultConfigurationError(f"Empty 256-bit key material for {label}.")

    decoded: Optional[bytes] = None
    # 1. Exact 64-character hex string
    if len(candidate) == 64:
        try:
            decoded = bytes.fromhex(candidate)
        except ValueError:
            decoded = None

    # 2. Base64 / URL-safe base64 (typically 43 chars unpadded or 44 chars with '=')
    if decoded is None:
        if len(candidate) in (43, 44):
            padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
            for decoder in (base64.urlsafe_b64decode, base64.b64decode):
                try:
                    raw = decoder(padded.encode("ascii"))
                    if len(raw) == 32:
                        decoded = raw
                        break
                except (binascii.Error, ValueError, UnicodeEncodeError):
                    continue

    if decoded is None or len(decoded) != 32:
        raise VaultConfigurationError(
            f"Invalid {label}: expected base64/base64url or 64-hex encoding decoding to exactly 32 raw bytes (256 bits)."
        )

    if decoded == b"\x00" * 32 or len(set(decoded)) < 4:
        raise VaultConfigurationError(f"Invalid {label}: degenerate/low-entropy 256-bit key rejected.")

    return decoded


@dataclass(frozen=True)
class EncryptedVaultResult:
    """Metadata produced when encrypting plaintext into an immutable vault envelope."""

    key_id: str
    wrapped_dek: str
    plaintext_sha256: str
    additional_hashes: dict[str, str]
    ciphertext_sha256: str
    vault_hmac: str
    file_size_bytes: int


class VaultKeyring:
    """Versioned KEK keyring performing envelope DEK wrapping and streaming AES-256-GCM encryption."""

    def __init__(self, *, keys: dict[str, bytes], active_key_id: str, hmac_key: Optional[bytes] = None) -> None:
        if not keys:
            raise VaultConfigurationError("Vault keyring cannot be empty when vault encryption is enabled.")
        if active_key_id not in keys:
            raise VaultConfigurationError(
                f"Active vault key_id '{active_key_id}' is not present in VAULT_KEK_KEYRING_JSON."
            )
        self._keys = dict(keys)
        self.active_key_id = active_key_id
        self._hmac_key = hmac_key or HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"agentic-sherlock-vault-hmac",
            info=b"vault-tag-v1",
        ).derive(self._keys[active_key_id])

    @property
    def key_ids(self) -> list[str]:
        return list(self._keys.keys())

    def get_kek(self, key_id: str) -> bytes:
        if key_id not in self._keys:
            raise VaultConfigurationError(
                f"Vault key_id '{key_id}' not found in keyring; cannot unwrap evidence DEK."
            )
        return self._keys[key_id]

    def compute_vault_hmac(self, *, evidence_id: str, ciphertext_sha256: str, plaintext_sha256: str) -> str:
        msg = f"{evidence_id}:{ciphertext_sha256}:{plaintext_sha256}".encode("utf-8")
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()

    def verify_vault_hmac(
        self,
        *,
        expected_hmac: str,
        evidence_id: str,
        ciphertext_sha256: str,
        plaintext_sha256: str,
    ) -> bool:
        computed = self.compute_vault_hmac(
            evidence_id=evidence_id,
            ciphertext_sha256=ciphertext_sha256,
            plaintext_sha256=plaintext_sha256,
        )
        return hmac.compare_digest(computed, expected_hmac)

    def wrap_dek(self, dek: bytes, *, evidence_id: str, key_id: Optional[str] = None) -> tuple[str, str]:
        target_key_id = key_id or self.active_key_id
        kek = self.get_kek(target_key_id)
        nonce = os.urandom(12)
        aad = f"DEK_WRAP:{target_key_id}:{evidence_id}".encode("utf-8")
        ct = AESGCM(kek).encrypt(nonce, dek, aad)
        wrapped = json.dumps(
            {
                "v": 1,
                "key_id": target_key_id,
                "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
                "ct": base64.urlsafe_b64encode(ct).decode("ascii"),
            },
            separators=(",", ":"),
        )
        return target_key_id, wrapped

    def unwrap_dek(self, *, wrapped_dek: str, evidence_id: str, key_id: Optional[str] = None) -> bytes:
        try:
            payload = json.loads(wrapped_dek)
            resolved_key_id = str(payload.get("key_id") or key_id or "")
            if key_id and resolved_key_id and resolved_key_id != key_id:
                raise VaultIntegrityError(
                    f"Key ID mismatch on wrapped DEK: expected '{key_id}', found '{resolved_key_id}'."
                )
            nonce = base64.urlsafe_b64decode(payload["nonce"])
            ct = base64.urlsafe_b64decode(payload["ct"])
        except VaultIntegrityError:
            raise
        except Exception as exc:
            raise VaultIntegrityError(f"Malformed wrapped DEK structure: {exc}") from exc

        kek = self.get_kek(resolved_key_id)
        aad = f"DEK_WRAP:{resolved_key_id}:{evidence_id}".encode("utf-8")
        try:
            dek = AESGCM(kek).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise VaultIntegrityError(
                f"Failed to unwrap DEK under KEK '{resolved_key_id}' (invalid GCM tag)."
            ) from exc
        if len(dek) != 32:
            raise VaultIntegrityError("Unwrapped DEK length invalid.")
        return dek

    def rotate_wrapped_dek(
        self,
        *,
        wrapped_dek: str,
        evidence_id: str,
        current_key_id: str,
        target_key_id: Optional[str] = None,
    ) -> tuple[str, str]:
        """Re-wrap an existing DEK under a newer KEK version without altering vault ciphertext."""
        dek = self.unwrap_dek(wrapped_dek=wrapped_dek, evidence_id=evidence_id, key_id=current_key_id)
        return self.wrap_dek(dek, evidence_id=evidence_id, key_id=target_key_id or self.active_key_id)

    @staticmethod
    def _derive_stream_key(dek: bytes, salt: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"sherlock-vault-stream-v1",
        ).derive(dek)

    def encrypt_stream_to_path(
        self,
        *,
        source_stream: BinaryIO,
        dest_path: Path,
        evidence_id: str,
        include_md5: bool = False,
    ) -> EncryptedVaultResult:
        """Hash plaintext in single pass while encrypting into chunked AES-256-GCM envelope."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dek = os.urandom(32)
        key_id, wrapped_dek = self.wrap_dek(dek, evidence_id=evidence_id)

        salt = os.urandom(16)
        nonce_prefix = os.urandom(8)
        stream_key = self._derive_stream_key(dek, salt)
        aesgcm = AESGCM(stream_key)

        p_sha256 = hashlib.sha256()
        p_sha512 = hashlib.sha512()
        p_sha3_256 = hashlib.sha3_256()
        p_blake2b = hashlib.blake2b(digest_size=32)
        p_md5 = hashlib.md5() if include_md5 else None

        ct_hasher = hashlib.sha256()
        total_size = 0

        header = VAULT_MAGIC + bytes([VAULT_VERSION]) + salt + nonce_prefix
        temp_path = dest_path.with_suffix(dest_path.suffix + ".tmp")

        try:
            with temp_path.open("wb") as out_f:
                out_f.write(header)
                ct_hasher.update(header)

                chunk_index = 0
                current_chunk = source_stream.read(CHUNK_SIZE)
                while True:
                    next_chunk = source_stream.read(CHUNK_SIZE)
                    is_final = len(next_chunk) == 0

                    total_size += len(current_chunk)
                    p_sha256.update(current_chunk)
                    p_sha512.update(current_chunk)
                    p_sha3_256.update(current_chunk)
                    p_blake2b.update(current_chunk)
                    if p_md5 is not None:
                        p_md5.update(current_chunk)

                    nonce = nonce_prefix + struct.pack(">I", chunk_index)
                    aad = f"{evidence_id}:{chunk_index}:{1 if is_final else 0}".encode("utf-8")
                    ct = aesgcm.encrypt(nonce, current_chunk, aad)
                    frame = struct.pack(">I?", len(ct), is_final) + ct
                    out_f.write(frame)
                    ct_hasher.update(frame)

                    if is_final:
                        break
                    chunk_index += 1
                    current_chunk = next_chunk

                out_f.flush()
                os.fsync(out_f.fileno())
            os.replace(temp_path, dest_path)
        finally:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)

        plaintext_sha256 = p_sha256.hexdigest()
        ciphertext_sha256 = ct_hasher.hexdigest()
        additional: dict[str, str] = {
            "sha512": p_sha512.hexdigest(),
            "sha3_256": p_sha3_256.hexdigest(),
            "blake2b": p_blake2b.hexdigest(),
        }
        if p_md5 is not None:
            additional["md5"] = p_md5.hexdigest()

        vault_hmac = self.compute_vault_hmac(
            evidence_id=evidence_id,
            ciphertext_sha256=ciphertext_sha256,
            plaintext_sha256=plaintext_sha256,
        )
        return EncryptedVaultResult(
            key_id=key_id,
            wrapped_dek=wrapped_dek,
            plaintext_sha256=plaintext_sha256,
            additional_hashes=additional,
            ciphertext_sha256=ciphertext_sha256,
            vault_hmac=vault_hmac,
            file_size_bytes=total_size,
        )

    def decrypt_to_path(
        self,
        *,
        encrypted_path: Path,
        dest_path: Optional[Path],
        evidence_id: str,
        wrapped_dek: str,
        key_id: str,
        expected_ciphertext_sha256: Optional[str] = None,
        expected_plaintext_sha256: Optional[str] = None,
    ) -> tuple[str, str]:
        """Verify ciphertext integrity and decrypt envelope to dest_path (or verify-only when dest_path is None)."""
        if not encrypted_path.exists():
            raise VaultIntegrityError("Encrypted vault artifact missing from custody storage.")

        dek = self.unwrap_dek(wrapped_dek=wrapped_dek, evidence_id=evidence_id, key_id=key_id)
        ct_hasher = hashlib.sha256()
        pt_hasher = hashlib.sha256()

        temp_dest: Optional[Path] = None
        out_f = None
        if dest_path is not None:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            temp_dest = dest_path.with_suffix(dest_path.suffix + ".dec.tmp")
            out_f = temp_dest.open("wb")

        try:
            with encrypted_path.open("rb") as in_f:
                header = in_f.read(len(VAULT_MAGIC) + 1 + 16 + 8)
                if len(header) != len(VAULT_MAGIC) + 1 + 16 + 8 or not header.startswith(VAULT_MAGIC):
                    raise VaultIntegrityError("Invalid encrypted vault header magic.")
                version = header[len(VAULT_MAGIC)]
                if version != VAULT_VERSION:
                    raise VaultIntegrityError(f"Unsupported encrypted vault envelope version: {version}.")
                salt = header[len(VAULT_MAGIC) + 1 : len(VAULT_MAGIC) + 17]
                nonce_prefix = header[len(VAULT_MAGIC) + 17 :]
                ct_hasher.update(header)

                aesgcm = AESGCM(self._derive_stream_key(dek, salt))
                chunk_index = 0
                saw_final = False

                while True:
                    frame_hdr = in_f.read(5)
                    if not frame_hdr:
                        break
                    if len(frame_hdr) != 5:
                        raise VaultIntegrityError("Truncated encrypted vault frame header.")
                    ct_len, is_final = struct.unpack(">I?", frame_hdr)
                    ct_bytes = in_f.read(ct_len)
                    if len(ct_bytes) != ct_len:
                        raise VaultIntegrityError("Truncated encrypted vault chunk payload.")

                    ct_hasher.update(frame_hdr)
                    ct_hasher.update(ct_bytes)

                    nonce = nonce_prefix + struct.pack(">I", chunk_index)
                    aad = f"{evidence_id}:{chunk_index}:{1 if is_final else 0}".encode("utf-8")
                    try:
                        pt = aesgcm.decrypt(nonce, ct_bytes, aad)
                    except InvalidTag as exc:
                        raise VaultIntegrityError(
                            f"AES-256-GCM ciphertext authentication failed at chunk {chunk_index}."
                        ) from exc

                    pt_hasher.update(pt)
                    if out_f is not None:
                        out_f.write(pt)

                    chunk_index += 1
                    if is_final:
                        saw_final = True
                        trailing = in_f.read(1)
                        if trailing:
                            raise VaultIntegrityError("Unexpected trailing bytes after final vault chunk.")
                        break

                if not saw_final:
                    raise VaultIntegrityError("Encrypted vault stream ended before final authenticated chunk.")

            actual_ct_sha256 = ct_hasher.hexdigest()
            actual_pt_sha256 = pt_hasher.hexdigest()

            if expected_ciphertext_sha256 and actual_ct_sha256 != expected_ciphertext_sha256:
                raise VaultIntegrityError(
                    f"Ciphertext SHA-256 mismatch: expected {expected_ciphertext_sha256}, observed {actual_ct_sha256}."
                )
            if expected_plaintext_sha256 and actual_pt_sha256 != expected_plaintext_sha256:
                raise VaultIntegrityError(
                    f"Decrypted plaintext SHA-256 mismatch: expected {expected_plaintext_sha256}, observed {actual_pt_sha256}."
                )

            if out_f is not None and temp_dest is not None and dest_path is not None:
                out_f.flush()
                os.fsync(out_f.fileno())
                out_f.close()
                out_f = None
                os.replace(temp_dest, dest_path)

            return actual_ct_sha256, actual_pt_sha256
        finally:
            if out_f is not None:
                out_f.close()
            if temp_dest is not None and temp_dest.exists():
                temp_dest.unlink(missing_ok=True)


def load_vault_keyring(settings: Any) -> Optional[VaultKeyring]:
    """Load and validate the 256-bit KEK keyring from Settings.

    Returns None only when vault encryption is disabled (dev/CI opt-in mode).
    Fails closed with VaultConfigurationError if enabled without valid keys, or in production.
    """
    encryption_required = settings.effective_vault_encryption_enabled()
    keys: dict[str, bytes] = {}

    if settings.vault_kek_keyring_json:
        try:
            raw_map = json.loads(settings.vault_kek_keyring_json)
        except json.JSONDecodeError as exc:
            raise VaultConfigurationError(f"VAULT_KEK_KEYRING_JSON is not valid JSON: {exc}") from exc
        if not isinstance(raw_map, dict):
            raise VaultConfigurationError("VAULT_KEK_KEYRING_JSON must be a JSON object of key_id -> encoded key.")
        for k_id, encoded in raw_map.items():
            keys[str(k_id)] = decode_256bit_key_material(str(encoded), label=f"KEK[{k_id}]")
    elif settings.vault_master_key:
        keys[settings.vault_active_key_id] = decode_256bit_key_material(
            settings.vault_master_key,
            label=f"VAULT_MASTER_KEY[{settings.vault_active_key_id}]",
        )

    if not encryption_required and not keys:
        return None

    if not keys:
        raise VaultConfigurationError(
            "Vault encryption is active (or APP_ENV=production), but no 256-bit KEK is configured. "
            "Set VAULT_KEK_KEYRING_JSON or VAULT_MASTER_KEY with a valid 256-bit base64url/64-hex key."
        )

    hmac_key: Optional[bytes] = None
    if getattr(settings, "audit_hmac_key", None):
        hmac_key = decode_256bit_key_material(settings.audit_hmac_key, label="AUDIT_HMAC_KEY")

    return VaultKeyring(keys=keys, active_key_id=settings.vault_active_key_id, hmac_key=hmac_key)


def validate_production_security_settings(settings: Any) -> None:
    """Enforce fail-closed startup guard for cryptographic settings in production or when vault encryption is enabled."""
    is_prod = str(getattr(settings, "app_env", "development")).lower() == "production"
    if is_prod:
        secret = str(getattr(settings, "secret_key", ""))
        if (
            "change-me" in secret
            or "dev-insecure" in secret
            or len(secret.encode("utf-8")) < 32
        ):
            raise VaultConfigurationError(
                "Production SECRET_KEY must be replaced with a cryptographically random secret (>= 32 bytes)."
            )
        decode_256bit_key_material(getattr(settings, "audit_hmac_key", None), label="AUDIT_HMAC_KEY")
        load_vault_keyring(settings)
    elif settings.effective_vault_encryption_enabled():
        load_vault_keyring(settings)

