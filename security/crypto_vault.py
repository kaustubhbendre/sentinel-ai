"""
security/crypto_vault.py
AES-256-GCM encryption for stored diagnostic reports and Ed25519 verification for secure updates.
"""

import base64
import json
import os
import secrets
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils.incident_log import get_data_dir


class CryptoVault:
    """Encrypts and decrypts sensitive local JSON data using AES-256-GCM."""

    def __init__(self, key_bytes: Optional[bytes] = None, key_path: Optional[Path] = None):
        if key_bytes is not None:
            if len(key_bytes) != 32:
                raise ValueError("AES-256 key must be exactly 32 bytes.")
            self._key = key_bytes
        else:
            env_key = os.getenv("SENTINEL_ENCRYPTION_KEY", "").strip()
            if env_key:
                decoded = base64.urlsafe_b64decode(env_key.encode("ascii"))
                if len(decoded) != 32:
                    raise ValueError("SENTINEL_ENCRYPTION_KEY must decode to 32 bytes.")
                self._key = decoded
            else:
                target = key_path or (get_data_dir() / ".vault.key")
                self._key = self._load_or_create_key(target)
        self._aes = AESGCM(self._key)

    @staticmethod
    def _load_or_create_key(target: Path) -> bytes:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raw = target.read_bytes()
            if len(raw) == 32:
                return raw
        key = secrets.token_bytes(32)
        target.write_bytes(key)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return key

    def encrypt_bytes(self, plaintext: bytes) -> str:
        """Return base64-encoded (12-byte nonce + ciphertext + GCM tag)."""
        nonce = secrets.token_bytes(12)
        ciphertext = self._aes.encrypt(nonce, plaintext, None)
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def decrypt_bytes(self, token: str) -> bytes:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) < 28:  # 12 nonce + 16 GCM tag minimum
            raise ValueError("Encrypted payload is too short or corrupted.")
        nonce, ciphertext = raw[:12], raw[12:]
        return self._aes.decrypt(nonce, ciphertext, None)

    def encrypt_json(self, payload: dict) -> str:
        return self.encrypt_bytes(json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def decrypt_json(self, token: str) -> dict:
        return json.loads(self.decrypt_bytes(token).decode("utf-8"))

    def save_encrypted_json(self, path: Path, payload: dict) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.encrypt_json(payload), encoding="utf-8")
        return path

    def load_encrypted_json(self, path: Path) -> dict:
        return self.decrypt_json(path.read_text(encoding="utf-8"))


def verify_update_signature(payload: bytes, signature_b64: str, public_key_b64: str) -> bool:
    """
    Verify an Ed25519 signature before trusting any software update manifest or package.
    Returns False if signature or key is invalid or tampered.
    """
    try:
        pub_raw = base64.b64decode(public_key_b64.encode("ascii"))
        sig_raw = base64.b64decode(signature_b64.encode("ascii"))
        public_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        public_key.verify(sig_raw, payload)
        return True
    except Exception:
        return False
