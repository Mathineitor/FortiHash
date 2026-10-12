"""
Gestor de sesiones para autenticación biométrica.

CONVIVENCIA con tu `app/main.py:FAILED_ATTEMPTS`:
  - Tu lockout actual es por-IP, en memoria, persistente en log.
  - Este módulo añade:
      * challenges one-shot (anti-replay)
      * pre-auth tokens (entre F1 y F2)
      * session tokens (después de MFA completo)
  - Reutiliza tu logger `FortiHashAudit` para no duplicar el audit.
  - NO duplica el lockout: tus `_check_lockout` y `_register_failure`
    se llaman desde el router de auth.
"""
from __future__ import annotations

import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Literal

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

logger = logging.getLogger("FortiHashAudit")

CHALLENGE_TTL = 30
PRE_AUTH_TTL = 30
SESSION_TTL = 300
CHALLENGE_BYTES = 16

# Serializer — se inicializa con init_serializer()
_serializer: URLSafeTimedSerializer | None = None


def init_serializer(secret: bytes) -> None:
    """Inicializa el HMAC secret. Llamar UNA VEZ al startup."""
    global _serializer
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("secret must be ≥16 bytes")
    _serializer = URLSafeTimedSerializer(
        secret_key=bytes(secret),
        salt="fortihash-biometric-session-v1",
    )


def _require_serializer() -> URLSafeTimedSerializer:
    if _serializer is None:
        raise RuntimeError("serializer not initialized — call init_serializer() first")
    return _serializer


@dataclass
class SessionData:
    user_id: str
    username: str
    issued_at: float
    expires_at: float
    ip: str
    factors_verified: list[Literal["face", "password"]]

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def has_factor(self, factor: str) -> bool:
        return factor in self.factors_verified


class SessionManager:
    def __init__(self) -> None:
        self._challenges: dict[str, dict] = {}
        self._consumed: dict[str, float] = {}
        self._pre_auth: dict[str, dict] = {}
        self._sessions: dict[str, SessionData] = {}
        self._lock = threading.Lock()

    def create_challenge(self, user_id: str) -> dict:
        cid = secrets.token_urlsafe(16)
        nonce = secrets.token_hex(16)
        now = time.time()
        meta = {
            "challenge_id": cid,
            "nonce": nonce,
            "issued_at": now,
            "expires_at": now + CHALLENGE_TTL,
            "user_id": user_id,
            "consumed": False,
        }
        with self._lock:
            self._challenges[cid] = meta
        return meta

    def consume_challenge(self, challenge_id: str) -> dict | None:
        with self._lock:
            meta = self._challenges.get(challenge_id)
            if not meta or meta["consumed"] or time.time() > meta["expires_at"]:
                return None
            meta["consumed"] = True
            self._consumed[challenge_id] = time.time()
            return meta

    def is_challenge_valid(self, challenge_id: str) -> bool:
        meta = self._challenges.get(challenge_id)
        return bool(meta and not meta["consumed"] and time.time() <= meta["expires_at"])

    def create_pre_auth(self, user_id: str, username: str, ip: str) -> str:
        now = time.time()
        payload = {
            "user_id": user_id, "username": username, "issued_at": now,
            "expires_at": now + PRE_AUTH_TTL, "ip": ip, "type": "pre_auth",
        }
        token = _require_serializer().dumps(payload)
        with self._lock:
            self._pre_auth[token] = payload
        return token

    def verify_pre_auth(self, token: str) -> dict | None:
        try:
            payload = _require_serializer().loads(token, max_age=PRE_AUTH_TTL)
        except (BadSignature, SignatureExpired):
            return None
        with self._lock:
            stored = self._pre_auth.get(token)
            if not stored or stored.get("type") != "pre_auth":
                return None
            return payload

    def consume_pre_auth(self, token: str) -> None:
        with self._lock:
            self._pre_auth.pop(token, None)

    def create_session(
        self, user_id: str, username: str, ip: str, factors: list[str]
    ) -> tuple[str, SessionData]:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        data = SessionData(
            user_id=user_id, username=username,
            issued_at=now, expires_at=now + SESSION_TTL,
            ip=ip, factors_verified=factors,
        )
        with self._lock:
            self._sessions[sid] = data
        return sid, data

    def get_session(self, sid: str) -> SessionData | None:
        with self._lock:
            data = self._sessions.get(sid)
        if not data or data.is_expired():
            self.revoke(sid)
            return None
        return data

    def revoke(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)

    def cleanup(self) -> None:
        now = time.time()
        with self._lock:
            for cid in list(self._challenges):
                if self._challenges[cid]["expires_at"] < now:
                    del self._challenges[cid]
            for cid in list(self._consumed):
                if now - self._consumed[cid] > 3600:
                    del self._consumed[cid]
            for tok in list(self._pre_auth):
                try:
                    _require_serializer().loads(tok, max_age=PRE_AUTH_TTL)
                except Exception:
                    self._pre_auth.pop(tok, None)
            for sid in list(self._sessions):
                if self._sessions[sid].is_expired():
                    del self._sessions[sid]