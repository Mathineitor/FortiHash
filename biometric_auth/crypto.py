"""
AES-256-GCM para cifrar los embeddings biométricos.

Por qué AES-256-GCM y NO Fernet (que es lo que usa tu FortiHash):
  - Fernet = AES-128-CBC + HMAC-SHA256. Es seguro pero:
      * 128 bits de clave (no 256)
      * CBC tiene riesgo de padding oracle (mitigado por Fernet)
      * 96-bit nonce fijo (time-based)
  - Para datos biométricos queremos 256 bits y un nonce aleatorio
    por cifrado (más seguro, menos footguns).

Ambos coexisten: tu vault.enc sigue con Fernet, los embeddings van
en `biometric_vault.enc` con AES-256-GCM.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES: Final[int] = 12  # 96 bits — estándar GCM
TAG_BYTES: Final[int] = 16


@dataclass
class EncryptedBlob:
    nonce: bytes
    ciphertext: bytes  # ciphertext + tag concatenados por AESGCM

    def pack(self) -> bytes:
        return self.nonce + self.ciphertext

    @classmethod
    def unpack(cls, data: bytes) -> "EncryptedBlob":
        if len(data) < NONCE_BYTES + TAG_BYTES:
            raise ValueError("ciphertext too short")
        return cls(nonce=data[:NONCE_BYTES], ciphertext=data[NONCE_BYTES:])


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> EncryptedBlob:
    """AES-256-GCM. `aad` autentica metadata sin cifrarla."""
    if len(key) != 32:
        raise ValueError(f"key must be 32 bytes, got {len(key)}")
    nonce = secrets.token_bytes(NONCE_BYTES)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return EncryptedBlob(nonce=nonce, ciphertext=ct)


def aes_decrypt(key: bytes, blob: EncryptedBlob, aad: bytes | None = None) -> bytes:
    """Descifra + verifica integridad. Falla con ValueError si fue alterado."""
    if len(key) != 32:
        raise ValueError(f"key must be 32 bytes, got {len(key)}")
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(blob.nonce, blob.ciphertext, aad)
    except InvalidTag as e:
        raise ValueError("authentication failed — tampered or wrong key") from e


def encrypt_file_atomic(path, key: bytes, data: bytes, aad: bytes | None = None) -> None:
    """Escribe cifrado de forma atómica (write-temp + rename)."""
    blob = aes_encrypt(key, data, aad)
    tmp = str(path) + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob.pack())
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def decrypt_file(path, key: bytes, aad: bytes | None = None) -> bytes:
    with open(path, "rb") as f:
        return aes_decrypt(key, EncryptedBlob.unpack(f.read()), aad)