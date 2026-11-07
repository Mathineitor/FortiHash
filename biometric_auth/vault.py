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
import hashlib
import json
import logging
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
from biometric_auth.kdf import (
    constant_time_compare,
    derive_biometric_master_key,
    derive_embedding_key,
    get_or_create_pepper,
    new_salt,
)

# Reutilizamos tu hash engine
from integrity_validator.hash_engine import compute_hash

logger = logging.getLogger("FortiHashAudit")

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
_CURRENT_MASTER_PASSWORD: str | None = None

_PASSWORD_VERIFIER_PATH = "biometric_password_verifier.json"


def set_embedding_key(key: bytes | None) -> None:
    global _CURRENT_EMBEDDING_KEY
    if key is not None and len(key) != 32:
        raise ValueError("embedding key must be 32 bytes")
    _CURRENT_EMBEDDING_KEY = key


def get_embedding_key() -> bytes | None:
    return _CURRENT_EMBEDDING_KEY


def set_active_master_password(password: str | None) -> None:
    global _CURRENT_MASTER_PASSWORD
    _CURRENT_MASTER_PASSWORD = password


def get_active_master_password() -> str | None:
    return _CURRENT_MASTER_PASSWORD


def _compute_verifier(master_key: bytes) -> bytes:
    return hashlib.sha256(master_key + b"fortihash-biometric-verifier-v1").digest()


def _save_password_verifier(username: str, user_id: str, salt: bytes, verifier: bytes) -> None:
    data = {}
    if os.path.exists(_PASSWORD_VERIFIER_PATH):
        try:
            data = json.loads(open(_PASSWORD_VERIFIER_PATH, "r", encoding="utf-8").read())
        except Exception:
            data = {}
    data[username] = {
        "user_id": user_id,
        "salt_hex": salt.hex(),
        "verifier_hex": verifier.hex(),
    }
    with open(_PASSWORD_VERIFIER_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _load_password_verifier(username: str) -> dict | None:
    if not os.path.exists(_PASSWORD_VERIFIER_PATH):
        return None
    try:
        data = json.loads(open(_PASSWORD_VERIFIER_PATH, "r", encoding="utf-8").read())
        return data.get(username)
    except Exception:
        return None


def unlock_biometrics_with_master_password(master_password: str) -> bool:
    """
    Restaura la clave de cifrado biométrica en memoria tras iniciar sesión con la clave maestra.
    Permite que Face ID funcione posteriormente sin requerir volver a ingresar la clave maestra.
    """
    set_active_master_password(master_password)

    if not os.path.exists(_PASSWORD_VERIFIER_PATH):
        return False

    try:
        data = json.loads(open(_PASSWORD_VERIFIER_PATH, "r", encoding="utf-8").read())
    except Exception:
        return False

    if not data:
        return False

    pepper = get_or_create_pepper()
    for username, creds in data.items():
        try:
            salt = bytes.fromhex(creds["salt_hex"])
            expected = bytes.fromhex(creds["verifier_hex"])
            master_key = derive_biometric_master_key(master_password, salt)
            actual = _compute_verifier(master_key)
            if constant_time_compare(actual, expected):
                embedding_key = derive_embedding_key(master_key, salt, pepper)
                set_embedding_key(embedding_key)
                logger.info(f"Clave biométrica restaurada en memoria para {username}.")
                return True
        except Exception as e:
            logger.error(f"Error restaurando credencial biométrica para {username}: {e}")
            continue

    return False


def update_biometrics_master_password(old_password: str, new_password: str) -> bool:
    """
    Actualiza la bóveda biométrica y su verificador cuando cambia la contraseña maestra.
    """
    set_active_master_password(new_password)
    bstore = BiometricVaultStore()
    if not os.path.exists(_PASSWORD_VERIFIER_PATH):
        return False

    try:
        data = json.loads(open(_PASSWORD_VERIFIER_PATH, "r", encoding="utf-8").read())
    except Exception:
        return False

    pepper = get_or_create_pepper()
    for username, creds in data.items():
        try:
            old_salt = bytes.fromhex(creds["salt_hex"])
            old_master_key = derive_biometric_master_key(old_password, old_salt)
            expected = bytes.fromhex(creds["verifier_hex"])
            if constant_time_compare(_compute_verifier(old_master_key), expected):
                old_emb_key = derive_embedding_key(old_master_key, old_salt, pepper)
                vault = None
                if bstore.exists():
                    try:
                        vault = bstore.load(old_emb_key)
                    except Exception as e:
                        logger.warning(f"No se pudo cargar la bóveda biométrica anterior: {e}")

                new_salt_val = new_salt()
                new_master_key = derive_biometric_master_key(new_password, new_salt_val)
                new_emb_key = derive_embedding_key(new_master_key, new_salt_val, pepper)
                set_embedding_key(new_emb_key)

                if vault is not None:
                    bstore._save(vault, vault.embeddings[0].challenge_id if vault.embeddings else "")

                _save_password_verifier(
                    username=username,
                    user_id=creds.get("user_id", ""),
                    salt=new_salt_val,
                    verifier=_compute_verifier(new_master_key),
                )
                logger.info(f"Bóveda biométrica actualizada con nueva contraseña maestra para {username}.")
                return True
        except Exception as e:
            logger.error(f"Error actualizando bóveda biométrica para {username}: {e}")
            continue

    return False


def clear_biometrics_session() -> None:
    set_embedding_key(None)
    set_active_master_password(None)
