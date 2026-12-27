"""Cifrado de la bóveda clásica de FortiHash — AES-256-GCM.

Migración (Fase 1):
  - Antes: Fernet (AES-128-CBC + HMAC) con clave derivada en Base64.
  - Ahora: AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`)
    con clave de 32 bytes derivada por PBKDF2-HMAC-SHA256 (600_000 iteraciones).

Formato en disco (v2), alineado a bytes:
    [MAGIC 4B "FH02"][salt 16B][nonce 12B][ciphertext + tag 16B]

  - `salt`: aleatorio de 16 bytes, generado al crear la bóveda (o al rotar la
    contraseña maestra) y persistido en la cabecera. Es *estable* por bóveda:
    la clave derivada vive en la sesión del servidor (ver
    `app/vault_session.py`), así que no puede cambiar en cada guardado o la
    sesión quedaría desincronizada. El nonce sí es único por operación.
  - `nonce`: 12 bytes aleatorios (`secrets.token_bytes`) por cada cifrado.
  - AAD = MAGIC + salt: la cabecera queda autenticada por el tag GCM.

Ruptura de formato deliberada: las bóvedas Fernet v1 NO se pueden leer con
este módulo (ver `is_gcm_vault`). Es una herramienta en Beta; hay que crear
una bóveda nueva. No se mantiene fallback Fernet: volver a aceptar el
formato débil sería lo contrario de la migración.

Compatibilidad API interna:
  - `derive_key(password, salt) -> bytes` devuelve ahora los 32 bytes crudos
    (antes: Base64). PBKDF2 produce exactamente los mismos bytes, por lo que
    `biometric_auth.kdf.derive_biometric_master_key` mantiene sus claves.
  - `encrypt_vault_data` / `decrypt_vault_data` (password) se conservan como
    atajos para creación/verificación; el flujo normal usa las variantes
    `_with_key` con la clave de sesión del servidor.
"""
from __future__ import annotations

import json
import secrets
import string
from typing import Dict, List, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Constantes de seguridad
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
PBKDF2_ITERATIONS = 600_000
VAULT_MAGIC = b"FH02"
_HEADER_SIZE = len(VAULT_MAGIC) + SALT_SIZE + NONCE_SIZE  # 32


def generate_secure_password(
    length: int = 16,
    use_digits: bool = True,
    use_symbols: bool = True,
    use_uppercase: bool = True,
) -> str:
    """
    Genera una contraseña usando exclusivamente el módulo secrets (CS-PRNG).
    Garantiza que contenga al menos un carácter de cada conjunto seleccionado.
    """
    if length < 8:
        raise ValueError("La longitud mínima recomendada es de 8 caracteres.")

    lowercase = string.ascii_lowercase
    digits = string.digits if use_digits else ""
    symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?" if use_symbols else ""
    uppercase = string.ascii_uppercase if use_uppercase else ""

    alphabet = lowercase + digits + symbols + uppercase
    if not alphabet:
        raise ValueError("Debes seleccionar al menos un tipo de carácter.")

    # Asegurar al menos un carácter de cada tipo seleccionado
    password = []
    password.append(secrets.choice(lowercase))
    if use_digits:
        password.append(secrets.choice(digits))
    if use_symbols:
        password.append(secrets.choice(symbols))
    if use_uppercase:
        password.append(secrets.choice(uppercase))

    # Completar el resto de la longitud deseada
    password.extend(secrets.choice(alphabet) for _ in range(length - len(password)))

    # Mezclar la lista de manera segura
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def derive_key(master_password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 → clave cruda de 32 bytes para AES-256-GCM."""
    if len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be {SALT_SIZE} bytes, got {len(salt)}")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(master_password.encode("utf-8"))


def derive_vault_key(master_password: str, salt: bytes) -> bytearray:
    """
    Como `derive_key`, pero en `bytearray` mutable: es el tipo que guarda la
    sesión del servidor para poder sobrescribirla con ceros al bloquear.
    """
    return bytearray(derive_key(master_password, salt))


def new_vault_salt() -> bytes:
    """Salt aleatorio de 16 bytes para una bóveda nueva / rotación de clave."""
    return secrets.token_bytes(SALT_SIZE)


def is_gcm_vault(blob: bytes) -> bool:
    """True si el blob usa el formato AES-256-GCM v2 (magic `FH02`)."""
    return bytes(blob[: len(VAULT_MAGIC)]) == VAULT_MAGIC


def _parse_header(blob: bytes) -> tuple[bytes, bytes, bytes]:
    """Devuelve (salt, nonce, ciphertext) validando magic y longitud mínima."""
    if not is_gcm_vault(blob):
        raise ValueError(
            "unsupported_vault_format: formato heredado (Fernet) incompatible — "
            "crea una bóveda nueva"
        )
    if len(blob) <= _HEADER_SIZE:
        raise ValueError("El archivo cifrado está corrupto o inválido.")
    salt = bytes(blob[len(VAULT_MAGIC) : len(VAULT_MAGIC) + SALT_SIZE])
    nonce = bytes(blob[len(VAULT_MAGIC) + SALT_SIZE : _HEADER_SIZE])
    return salt, nonce, bytes(blob[_HEADER_SIZE:])


def vault_salt_from_blob(blob: bytes) -> bytes:
    """Extrae el salt persistido en la cabecera de una bóveda GCM v2."""
    salt, _nonce, _ct = _parse_header(blob)
    return salt


def encrypt_vault_data_with_key(
    vault_key: bytes | bytearray,
    salt: bytes,
    data: Sequence[Dict],
) -> bytes:
    """
    Cifra con una clave ya derivada (sesión del servidor) y el salt estable
    de la bóveda. Nonce nuevo de 12 bytes en cada llamada.
    """
    if len(vault_key) != KEY_SIZE:
        raise ValueError(f"vault key must be {KEY_SIZE} bytes, got {len(vault_key)}")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be {SALT_SIZE} bytes, got {len(salt)}")
    nonce = secrets.token_bytes(NONCE_SIZE)
    aad = VAULT_MAGIC + salt
    ciphertext = AESGCM(bytes(vault_key)).encrypt(
        nonce, json.dumps(list(data)).encode("utf-8"), aad
    )
    return VAULT_MAGIC + salt + nonce + ciphertext


def decrypt_vault_data_with_key(
    vault_key: bytes | bytearray,
    encrypted_bytes: bytes,
) -> List[Dict]:
    """
    Descifra con la clave de sesión. Un bit alterado (salt, nonce o
    ciphertext) hace fallar el tag GCM → `ValueError` (encadena `InvalidTag`).
    """
    if len(vault_key) != KEY_SIZE:
        raise ValueError(f"vault key must be {KEY_SIZE} bytes, got {len(vault_key)}")
    salt, nonce, ciphertext = _parse_header(encrypted_bytes)
    try:
        plaintext = AESGCM(bytes(vault_key)).decrypt(
            nonce, ciphertext, VAULT_MAGIC + salt
        )
    except InvalidTag as e:
        raise ValueError(
            "Contraseña maestra incorrecta o datos alterados."
        ) from e
    return json.loads(plaintext.decode("utf-8"))


def encrypt_vault_data(master_password: str, data: List[Dict]) -> bytes:
    """
    Atajo con contraseña: genera un salt nuevo, deriva la clave y cifra.
    Salida: [MAGIC][salt 16B][nonce 12B][ciphertext+tag].
    """
    salt = new_vault_salt()
    return encrypt_vault_data_with_key(derive_key(master_password, salt), salt, data)


def decrypt_vault_data(master_password: str, encrypted_bytes: bytes) -> List[Dict]:
    """Atajo con contraseña: deriva desde el salt de la cabecera y descifra."""
    salt = vault_salt_from_blob(encrypted_bytes)
    return decrypt_vault_data_with_key(
        derive_key(master_password, salt), encrypted_bytes
    )


def update_biometrics_master_password(old_master_password: str, new_master_password: str):
    """
    Actualiza el password maestro biométrico derivando la nueva clave y
    volviendo a cifrar el vault biométrico existente con la nueva clave.
    Esto mantiene la sincronización entre la bóveda de sesión y la bóveda de archivo.
    """
    import os
    from biometric_auth.sessions import get_biometric_vault_store
    from app.FortiHash import derive_vault_key, new_vault_salt, encrypt_vault_data_with_key

    # Cargar vault biométrica existente
    vault_file = "biometric_vault.enc"
    if not os.path.exists(vault_file):
        # No hay vault biométrico, crear uno nuevo con la nueva clave
        salt = new_vault_salt()
        vault_key = derive_vault_key(new_master_password, salt)
        encrypted = encrypt_vault_data_with_key(vault_key, salt, [])
        with open(vault_file, "wb") as f:
            f.write(encrypted)
        return

    # Leer vault biométrica existente y descifrar con la clave vieja
    with open(vault_file, "rb") as f:
        encrypted_bytes = f.read()

    try:
        vault_data = decrypt_vault_data(old_master_password, encrypted_bytes)
    except ValueError:
        # Si falla con la vieja clave, intentar con la nueva para ver si ya está actualizada
        try:
            vault_data = decrypt_vault_data(new_master_password, encrypted_bytes)
            # Ya está actualizada, nada que hacer
            return
        except ValueError:
            # No se puede descifrar con ninguna de las dos
            raise ValueError("No se puede actualizar el password biométrico: no se puede descifrar con la clave antigua ni la nueva.")

    # Crear nuevo vault con la nueva clave
    salt = new_vault_salt()
    vault_key = derive_vault_key(new_master_password, salt)
    new_encrypted = encrypt_vault_data_with_key(vault_key, salt, vault_data)
    with open(vault_file, "wb") as f:
        f.write(new_encrypted)
