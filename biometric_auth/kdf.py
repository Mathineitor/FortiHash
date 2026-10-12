"""
KDF para biometría — extensión que REUTILIZA tu `app.FortiHash.derive_key`.

NO duplica lógica: importa tu `derive_key` y `SALT_SIZE` y le añade
separación de dominios con HKDF + pepper del sistema.

Por qué NO reemplazar tu FortiHash.py:
  - Tu vault actual usa Fernet (AES-128-CBC + HMAC). Funciona.
  - Migrar todo a AES-256-GCM rompería la compatibilidad de vault.enc.
  - Este módulo SOLO añade una segunda capa para datos biométricos,
    que viven en `biometric_vault.enc` (archivo separado).

Capas:
  master_password  ─PBKDF2 (reusando tu derive_key)──►  master_key (32B)
  master_key + pepper + session_salt  ─HKDF-SHA256──►  embedding_key (32B)
  embedding_key  ─AES-256-GCM──►  biometric_vault.enc
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Reutilizamos tu código existente
from app.FortiHash import derive_key, SALT_SIZE  # noqa: F401


# Pepper del sistema (separado del vault, archivo 0600)
PEPPER_BYTES = 32
PEPPER_PATH = ".fortihash_biometric_pepper"


def new_salt(size: int = 16) -> bytes:
    """Genera una sal criptográficamente segura."""
    return secrets.token_bytes(size)


def get_or_create_pepper(path: str = PEPPER_PATH) -> bytes:
    """Carga o genera el pepper del sistema. 0600 en disco."""
    if os.path.exists(path):
        data = open(path, "rb").read()
        if len(data) == PEPPER_BYTES:
            return data
    pepper = secrets.token_bytes(PEPPER_BYTES)
    with open(path, "wb") as f:
        f.write(pepper)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return pepper


def derive_biometric_master_key(master_password: str, salt: bytes) -> bytes:
    """
    Deriva una clave específica para biometría a partir de la contraseña maestra.

    Usa TU `derive_key` (PBKDF2-HMAC-SHA256 600k iter) — mismo costo,
    mismo algoritmo. Solo cambia el "domain separation" via salt distinto.
    """
    import base64
    raw = base64.urlsafe_b64decode(derive_key(master_password, salt))
    return raw


def derive_embedding_key(
    master_key: bytes,
    session_salt: bytes,
    pepper: bytes,
) -> bytes:
    """
    Separa criptográficamente la clave de la vault de credenciales
    y la vault biométrica, vía HKDF-SHA256 + pepper.

    Si tu FortiHash actual es comprometido, la vault biométrica NO lo es.
    Si la vault biométrica es comprometida, la de credenciales NO lo es.
    """
    if len(pepper) < 16:
        raise ValueError("pepper too short — biometric setup corrupted")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_salt,
        info=b"fortihash-biometric-embedding-key-v1",
    )
    base = hkdf.derive(master_key)
    return hmac.new(pepper, base, hashlib.sha256).digest()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Comparación en tiempo constante (evita timing attacks)."""
    return hmac.compare_digest(a, b)