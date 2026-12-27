"""Sesión Zero-Knowledge de la bóveda en el backend (Fase 1).

Antes, el cliente guardaba la contraseña maestra en una variable global JS
(`activeMasterPassword`) y la reenviaba en cada `/api/vault/*`; el login
biométrico incluso devolvía `master_password` en el JSON.

Ahora:
  - Al autenticar (contraseña maestra o biometría), el servidor deriva la
    clave AES-256 de la bóveda y la guarda aquí, en RAM, indexada por un
    `session_id` aleatorio de 256 bits.
  - El navegador solo recibe ese `session_id` en una cookie
    `HttpOnly` + `SameSite=Strict` (+ `Secure` si `FORTIHASH_COOKIE_SECURE`
    está activo; por defecto no, porque FortiHash corre en http://127.0.0.1).
    JS no puede leerla: no hay forma de exfiltrar la clave desde el cliente.
  - TTL de *inactividad* de 5 minutos con renovación deslizante: cada
    petición válida (ver `get`) extiende la expiración.
  - `destroy()` sobrescribe los `bytearray` de la clave (y de la clave de
    embeddings biométricos, si existe) con ceros antes de descartarlos.

La clave derivada es un `bytearray` compartido por referencia: quien la
recibe vía `Depends(get_active_vault_key)` usa la misma memoria que la
sesión, por eso el borrado in-place al bloquear es efectivo y verificable.

Nota honesta de alcance: es un almacén en memoria de un solo proceso
(suficiente para el despliegue local 127.0.0.1 de FortiHash). Reiniciar el
servidor invalida todas las sesiones (fail-closed), que es el
comportamiento deseado.
"""
from __future__ import annotations

import os
import secrets
import threading
import time
from dataclasses import dataclass, field

from fastapi import HTTPException, Request, Response

SESSION_COOKIE_NAME = "fortihash_session"
SESSION_TTL_SECONDS = 300  # 5 minutos de inactividad (deslizante)


def cookie_secure() -> bool:
    """`Secure` configurable vía entorno (`FORTIHASH_COOKIE_SECURE=1`)."""
    return os.environ.get("FORTIHASH_COOKIE_SECURE", "").strip().lower() in {
        "1", "true", "yes",
    }


def _zeroize(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


@dataclass
class VaultSession:
    session_id: str
    vault_key: bytearray
    vault_salt: bytes
    embedding_key: bytearray | None = None
    username: str | None = None
    user_id: str | None = None
    factors: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    last_access_at: float = field(default_factory=time.time)
    expires_at: float = 0.0

    def __post_init__(self) -> None:
        if not self.expires_at:
            self.expires_at = self.created_at + SESSION_TTL_SECONDS

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) > self.expires_at

    def touch(self, now: float | None = None) -> None:
        """Renovación deslizante: la inactividad, no el login, manda."""
        now = time.time() if now is None else now
        self.last_access_at = now
        self.expires_at = now + SESSION_TTL_SECONDS

    def destroy(self) -> None:
        """Sobrescribe las claves en RAM y marca la sesión como muerta."""
        _zeroize(self.vault_key)
        _zeroize(self.embedding_key)
        self.expires_at = 0.0


class VaultSessionStore:
    """Almacén thread-safe de sesiones de bóveda en memoria del servidor."""

    def __init__(self, ttl_seconds: int = SESSION_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._sessions: dict[str, VaultSession] = {}
        self._lock = threading.Lock()

    def create(
        self,
        *,
        vault_key: bytes | bytearray,
        vault_salt: bytes,
        embedding_key: bytes | bytearray | None = None,
        username: str | None = None,
        user_id: str | None = None,
        factors: list[str] | None = None,
    ) -> VaultSession:
        session = VaultSession(
            session_id=secrets.token_urlsafe(32),
            vault_key=bytearray(vault_key),
            vault_salt=bytes(vault_salt),
            embedding_key=(
                bytearray(embedding_key) if embedding_key is not None else None
            ),
            username=username,
            user_id=user_id,
            factors=list(factors or []),
        )
        session.expires_at = session.created_at + self._ttl
        with self._lock:
            self._sessions[session.session_id] = session
        return session

    def get(self, session_id: str | None) -> VaultSession | None:
        """Devuelve la sesión viva y desliza su TTL; expira (y borra) si toca."""
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
        if session is None:
            return None
        if session.is_expired():
            self.destroy(session_id)
            return None
        session.touch()
        # touch() usa el TTL global; reaplicar el del store por si difiere.
        session.expires_at = session.last_access_at + self._ttl
        return session

    def destroy(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is not None:
            session.destroy()

    def get_by_request(self, request: Request) -> VaultSession | None:
        return self.get(request.cookies.get(SESSION_COOKIE_NAME))

    def destroy_by_request(self, request: Request) -> None:
        self.destroy(request.cookies.get(SESSION_COOKIE_NAME))

    def cleanup(self) -> None:
        now = time.time()
        with self._lock:
            expired = [
                sid for sid, s in self._sessions.items() if s.is_expired(now)
            ]
        for sid in expired:
            self.destroy(sid)


def get_vault_session_store(request: Request) -> VaultSessionStore:
    """Store único por app, creado perezosamente en `app.state`."""
    store = getattr(request.app.state, "vault_sessions", None)
    if store is None:
        store = VaultSessionStore()
        request.app.state.vault_sessions = store
    return store


def set_session_cookie(response: Response, session: VaultSession) -> None:
    """
    Cookie de sesión: HttpOnly (invisible para JS) + SameSite=Strict.
    Sin `max_age`: es cookie de sesión de navegador; el TTL real de
    inactividad lo impone el servidor (deslizante), no el cliente.
    """
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session.session_id,
        path="/",
        httponly=True,
        samesite="strict",
        secure=cookie_secure(),
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=cookie_secure(),
    )


def get_active_vault_session(request: Request) -> VaultSession:
    """Dependencia: sesión de bóveda válida (renueva el TTL deslizante)."""
    session = get_vault_session_store(request).get_by_request(request)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="vault_locked_or_session_expired",
        )
    return session


def get_active_vault_key(request: Request) -> bytearray:
    """
    Dependencia para endpoints `/api/vault/*` autenticados: devuelve la
    clave AES-256 derivada, directamente desde la sesión del servidor.
    El cliente ya no envía `master_password` en estas peticiones.
    """
    return get_active_vault_session(request).vault_key
