"""
Vault biométrica — SEPARADA de tu `vault.enc` de credenciales.

Razón de la separación:
  - Tu vault.enc almacena credenciales cifradas con Fernet.
  - La vault biométrica almacena embeddings de 512-D cifrados con AES-256-GCM.
  - Mezclarlas = un solo punto de compromiso. NO.
  - Llaves diferentes: aunque el atacante rompa una, la otra está segura.

Reutiliza `integrity_validator.hash_engine.compute_hash` para
calcular el SHA-256 del manifest (no reinventa la rueda).
"""
from __future__ import annotations

import base64
import json
import os
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from biometric_auth.crypto import (
    aes_decrypt,
    aes_encrypt,
    decrypt_file,
    encrypt_file_atomic,
)
from biometric_auth.kdf import new_salt

# Reutilizamos tu hash engine
from integrity_validator.hash_engine import compute_hash

VAULT_VERSION = 1
MAX_EMBEDDINGS = 32
EMBEDDING_DIM = 512


def _floats_to_bytes(floats: list[float]) -> bytes:
    return struct.pack(f"<{len(floats)}d", *floats)


def _bytes_to_floats(data: bytes) -> list[float]:
    n = len(data) // 8
    return list(struct.unpack(f"<{n}d", data))


@dataclass
class StoredEmbedding:
    id: str
    embedding: list[float]
    captured_at: float
    challenge_id: str
    liveness_score: float
    quality: float
    source: str = "enrollment"


@dataclass
class BiometricVault:
    version: int
    user_id: str
    username: str
    created_at: float
    updated_at: float
    embeddings: list[StoredEmbedding] = field(default_factory=list)
    is_initialized: bool = False

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "user_id": self.user_id,
            "username": self.username,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "is_initialized": self.is_initialized,
            "embeddings": [
                {
                    "id": e.id,
                    "embedding_b64": base64.b64encode(
                        _floats_to_bytes(e.embedding)
                    ).decode("ascii"),
                    "captured_at": e.captured_at,
                    "challenge_id": e.challenge_id,
                    "liveness_score": e.liveness_score,
                    "quality": e.quality,
                    "source": e.source,
                }
                for e in self.embeddings
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "BiometricVault":
        embs = []
        for e in data.get("embeddings", []):
            embs.append(StoredEmbedding(
                id=e["id"],
                embedding=_bytes_to_floats(base64.b64decode(e["embedding_b64"])),
                captured_at=e["captured_at"],
                challenge_id=e["challenge_id"],
                liveness_score=e["liveness_score"],
                quality=e["quality"],
                source=e.get("source", "enrollment"),
            ))
        return cls(
            version=data.get("version", VAULT_VERSION),
            user_id=data["user_id"],
            username=data["username"],
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            embeddings=embs,
            is_initialized=data.get("is_initialized", True),
        )


class BiometricVaultStore:
    def __init__(self, data_dir: str | Path = ".") -> None:
        self._dir = Path(data_dir)
        self._path = self._dir / "biometric_vault.enc"
        self._meta_path = self._dir / "biometric_vault.meta"

    def exists(self) -> bool:
        return self._path.exists()

    def create(self, username: str, embeddings: list[StoredEmbedding]) -> BiometricVault:
        if self.exists():
            raise RuntimeError("biometric vault already exists")
        if not embeddings:
            raise ValueError("at least one embedding required")
        now = time.time()
        vault = BiometricVault(
            version=VAULT_VERSION,
            user_id=str(uuid.uuid4()),
            username=username,
            created_at=now,
            updated_at=now,
            embeddings=embeddings,
            is_initialized=True,
        )
        self._save(vault, embeddings[0].challenge_id if embeddings else "")
        return vault

    def load(self, key: bytes) -> BiometricVault:
        if not self.exists():
            raise FileNotFoundError("biometric vault does not exist")
        aad = self._get_aad()
        plaintext = decrypt_file(self._path, key, aad=aad)
        return BiometricVault.from_dict(json.loads(plaintext))

    def add_embeddings(
        self, key: bytes, new_embs: list[StoredEmbedding]
    ) -> BiometricVault:
        vault = self.load(key)
        vault.embeddings.extend(new_embs)
        if len(vault.embeddings) > MAX_EMBEDDINGS:
            vault.embeddings = vault.embeddings[-MAX_EMBEDDINGS:]
        vault.updated_at = time.time()
        self._save(vault, new_embs[0].challenge_id if new_embs else "")
        return vault

    def _get_aad(self) -> bytes:
        if not self._meta_path.exists():
            return b"fortihash-biometric-vault-v1"
        try:
            meta = json.loads(self._meta_path.read_text())
            return meta.get("challenge_id", "").encode("utf-8")
        except Exception:
            return b"fortihash-biometric-vault-v1"

    def _save(self, vault: BiometricVault, challenge_id: str) -> None:
        aad = challenge_id.encode("utf-8") if challenge_id else b"fortihash-biometric-vault-v1"
        key = _CURRENT_EMBEDDING_KEY
        if key is None or len(key) != 32:
            raise RuntimeError("embedding key not set — call set_embedding_key first")
        plaintext = json.dumps(vault.to_dict()).encode("utf-8")
        encrypt_file_atomic(self._path, key, plaintext, aad=aad)
        sha256 = compute_hash(self._path.read_bytes(), "sha256")
        meta = {
            "challenge_id": challenge_id,
            "sha256": sha256,
            "updated_at": time.time(),
            "vault_size": self._path.stat().st_size,
        }
        tmp = str(self._meta_path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        os.replace(tmp, self._meta_path)

    def verify_integrity(self) -> bool:
        if not self.exists() or not self._meta_path.exists():
            return False
        try:
            meta = json.loads(self._meta_path.read_text())
            expected = meta.get("sha256")
            current = compute_hash(self._path.read_bytes(), "sha256")
            return expected == current
        except Exception:
            return False


_CURRENT_EMBEDDING_KEY: bytes | None = None


def set_embedding_key(key: bytes | None) -> None:
    global _CURRENT_EMBEDDING_KEY
    if key is not None and len(key) != 32:
        raise ValueError("embedding key must be 32 bytes")
    _CURRENT_EMBEDDING_KEY = key


def get_embedding_key() -> bytes | None:
    return _CURRENT_EMBEDDING_KEY