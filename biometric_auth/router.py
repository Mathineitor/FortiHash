"""
Router de autenticación biométrica para FortiHash.

CONVIVENCIA con tu main.py actual:
  - Reutiliza tu logger `FortiHashAudit`.
  - Reutiliza tu `FAILED_ATTEMPTS` para lockout (mismo dict, nuevas keys).
  - Reutiliza tu `request.client.host` para IP.
  - Añade prefijo `/api/biometric/*` para no colisionar con tus rutas.

Para integrar en tu main.py, después de crear `app`:
    from biometric_auth.router import register_biometric_routes
    register_biometric_routes(app)
"""
from __future__ import annotations

import base64
import json
import logging
import os
import time
from typing import Annotated

import cv2
import numpy as np
from fastapi import Header, HTTPException, Request
from app.security_events import (
    log_liveness_failure, log_authentication_event, log_rate_limit_block,
    log_hibp_breach_check, log_fim_change,
)
from pydantic import BaseModel, Field, ConfigDict

from biometric_auth.engine import BiometricEngine
from biometric_auth.kdf import (
    constant_time_compare,
    derive_biometric_master_key,
    derive_embedding_key,
    get_or_create_pepper,
    new_salt,
)
from biometric_auth.liveness import LivenessDetector
from biometric_auth.sessions import SessionManager
from biometric_auth.vault import (
    BiometricVaultStore,
    StoredEmbedding,
    get_embedding_key,
    set_embedding_key,
    clear_biometrics_session,
    _PASSWORD_VERIFIER_PATH,
    _save_password_verifier,
    _load_password_verifier,
    _compute_verifier,
)
from app.vault_session import VaultSession, VaultSessionStore, get_vault_session_store
import secrets

logger = logging.getLogger("FortiHashAudit")


# ===============================================================
# Schemas
# ===============================================================
USERNAME_RE = r"^[a-zA-Z0-9._-]{3,32}$"


class EnrollStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=32)


class EnrollFaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str
    username: str
    frames_b64: list[str] = Field(..., min_length=3, max_length=20)
    actions_performed: list[str] = []


class EnrollPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    master_password: str = Field(..., min_length=12, max_length=128)

    @classmethod
    def _check_password(cls, v: str) -> str:
        if len(v) < 12 or not (any(c.isupper() for c in v) and
                                any(c.islower() for c in v) and
                                any(c.isdigit() for c in v)):
            raise ValueError("password must be ≥12 chars with upper, lower, digit")
        return v


class LoginFaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str
    username: str
    frames_b64: list[str] = Field(..., min_length=3, max_length=20)
    actions_performed: list[str] = []


class LoginPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pre_auth_token: str
    master_password: str = Field(..., min_length=12, max_length=128)


# ===============================================================
# Helpers
# ===============================================================
def _decode_frame(b64: str) -> np.ndarray:
    try:
        raw = base64.b64decode(b64)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"invalid_base64: {e}")
    img = cv2.imdecode(np.frombuffer(raw, dtype=np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        raise HTTPException(status_code=400, detail="invalid_image")
    return img


def _ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def _ensure_session_manager(request: Request) -> SessionManager:
    if not hasattr(request.app.state, "biometric_sessions"):
        request.app.state.biometric_sessions = SessionManager()
    return request.app.state.biometric_sessions


# ===============================================================
# Router registration
# ===============================================================
def register_biometric_routes(app) -> None:
    """Registra todos los endpoints /api/biometric/* en tu FastAPI app."""

    @app.post("/api/biometric/enroll/start", tags=["Biometric Auth"])
    def enroll_start(payload: EnrollStartRequest, request: Request):
        import re
        if not re.match(USERNAME_RE, payload.username):
            raise HTTPException(status_code=400, detail="invalid username")
        sm = _ensure_session_manager(request)
        bstore = BiometricVaultStore()
        if bstore.exists():
            logger.warning(f"IP: {_ip(request)} - Intento de re-enroll biométrico.")
            raise HTTPException(status_code=409, detail="biometric already enrolled")
        ch = sm.create_challenge(user_id=payload.username)
        logger.info(f"IP: {_ip(request)} - Enroll biométrico iniciado: {payload.username}")
        return {
            "challenge_id": ch["challenge_id"],
            "nonce": ch["nonce"],
            "expires_at": ch["expires_at"],
        }

    @app.post("/api/biometric/enroll/face", tags=["Biometric Auth"])
    def enroll_face(payload: EnrollFaceRequest, request: Request):
        sm = _ensure_session_manager(request)
        bstore = BiometricVaultStore()
        ch = sm.consume_challenge(payload.challenge_id)
        if not ch or ch["user_id"] != payload.username:
            logger.warning(f"IP: {_ip(request)} - Enroll face: challenge inválido.")
            raise HTTPException(status_code=400, detail="invalid_or_expired_challenge")
        if bstore.exists():
            raise HTTPException(status_code=409, detail="already_enrolled")

        liveness = LivenessDetector()
        embeddings: list[np.ndarray] = []
        last_q = 0.0
        try:
            engine = BiometricEngine.get_instance()
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

        for f_b64 in payload.frames_b64:
            img = _decode_frame(f_b64)
            dets = engine.detect(img)
            if not dets:
                continue
            best = max(dets, key=lambda d: d.confidence)
            liveness.process_frame(img, best.landmarks, best.pose_angles)
            emb = engine.get_embedding(img)
            if emb is not None:
                embeddings.append(emb)
                last_q = best.confidence

        # Reducido a 2 muestras para tolerar cámaras con frames donde no se detecta rostro
        # (movimiento, iluminación, blur). El liveness sigue validando que es persona real.
        if len(embeddings) < 2:
            logger.warning(f"IP: {_ip(request)} - Enroll face: {len(embeddings)} muestras.")
            raise HTTPException(status_code=400, detail="not_enough_face_samples")
        lres = liveness.finalize()
        if not lres.passed:
            log_liveness_failure(
                request=request,
                reasons=", ".join(lres.reasons),
                enrollment=True,
            )
            log_authentication_event(
                request=request, action="enroll_liveness_fail", outcome="failed",
                severity="HIGH",
                message=f"Liveness detection failed during enrollment: {', '.join(lres.reasons)}",
                pid=0,
            )
            logger.warning(f"IP: {_ip(request)} - Enroll face: liveness failed: {lres.reasons}")
            raise HTTPException(status_code=400, detail=f"liveness_failed: {lres.reasons}")

        stored = [
            StoredEmbedding(
                id=f"emb_{int(time.time()*1e6)}_{i}",
                embedding=emb.tolist(),
                captured_at=time.time(),
                challenge_id=payload.challenge_id,
                liveness_score=lres.score,
                quality=float(last_q),
                source="enrollment",
            )
            for i, emb in enumerate(embeddings[:8])
        ]

        # Registro en VaultSessionStore para cookie session (zero-knowledge design)
        session_store = get_vault_session_store(request)
        first_emb = embeddings[0] if embeddings else None
        # NOTA: first_emb es un np.ndarray; no evaluarlo como booleano
        # (ValueError: truth value of an array is ambiguous). Usar `is not None`.
        embedding_key = bytearray(first_emb) if first_emb is not None else bytearray(32)
        session = VaultSession(
            session_id=secrets.token_urlsafe(32),
            vault_key=bytearray(32),  # derived later via /api/vault/unlock
            vault_salt=b"",
            embedding_key=embedding_key,
            user_id=payload.username,
            username=payload.username,
        )
        session_store.create(
            vault_key=session.vault_key,
            vault_salt=session.vault_salt,
            embedding_key=session.embedding_key,
            username=session.username,
            user_id=session.user_id,
        )
        # SOLUCIÓN: Guardar en la memoria temporal (RAM) en vez de intentar escribir al disco sin llave
        request.app.state.pending_biometrics = stored

        logger.info(f"IP: {_ip(request)} - Enroll face OK: {len(stored)} muestras guardadas en memoria temporal.")
        return {
            "samples_accepted": len(stored),
            "liveness_score": lres.score,
            "quality": last_q,
        }

    @app.post("/api/biometric/enroll/password", tags=["Biometric Auth"])
    def enroll_password(payload: EnrollPasswordRequest, request: Request):
        bstore = BiometricVaultStore()

        # SOLUCIÓN: Recuperar las fotos de la memoria temporal
        stored = getattr(request.app.state, "pending_biometrics", None)
        if not stored:
            raise HTTPException(status_code=400, detail="face_enrollment_required_first")

        try:
            EnrollPasswordRequest._check_password(payload.master_password)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        salt_user = new_salt()
        master_key = derive_biometric_master_key(payload.master_password, salt_user)
        pepper = get_or_create_pepper()
        embedding_key = derive_embedding_key(master_key, salt_user, pepper)
        # NO usar set_embedding_key/set_active_master_password global (zero-knowledge session)
        # La llave se deriva y se almacena en la sesión server-side vinculada a la cookie HttpOnly

        # SOLUCIÓN: Ahora que la llave de cifrado está generada, escribimos la bóveda en el disco duro
        vault = bstore.create(payload.username, stored)

        _save_password_verifier(
            username=payload.username,
            user_id=vault.user_id,
            salt=salt_user,
            verifier=_compute_verifier(master_key),
        )

        # Registro en VaultSessionStore para cookie session (zero-knowledge design)
        session_store = get_vault_session_store(request)
        session = VaultSession(
            session_id=secrets.token_urlsafe(32),
            vault_key=bytearray(32),  # derived later via /api/vault/unlock
            vault_salt=b"",
            embedding_key=bytearray(embedding_key),
            user_id=vault.user_id,
            username=vault.username,
        )
        session_store.create(
            vault_key=session.vault_key,
            vault_salt=session.vault_salt,
            embedding_key=session.embedding_key,
            username=session.username,
            user_id=session.user_id,
        )

        # Limpiar la memoria temporal por seguridad
        request.app.state.pending_biometrics = None

        logger.warning(f"IP: {_ip(request)} - Enroll password OK para {payload.username}.")
        return {"ok": True}

    @app.post("/api/biometric/login/start", tags=["Biometric Auth"])
    def login_start(request: Request):
        bstore = BiometricVaultStore()
        if not bstore.exists():
            raise HTTPException(status_code=400, detail="not_enrolled")
        sm = _ensure_session_manager(request)
        username = "unknown"
        if os.path.exists(_PASSWORD_VERIFIER_PATH):
            data = json.loads(open(_PASSWORD_VERIFIER_PATH).read())
            if data:
                username = list(data.keys())[0]
        ch = sm.create_challenge(user_id=username)
        return {
            "challenge_id": ch["challenge_id"],
            "nonce": ch["nonce"],
            "expires_at": ch["expires_at"],
        }

    @app.post("/api/biometric/login/face", tags=["Biometric Auth"])
    def login_face(payload: LoginFaceRequest, request: Request):
        sm = _ensure_session_manager(request)
        bstore = BiometricVaultStore()
        ch = sm.consume_challenge(payload.challenge_id)
        if not ch:
            raise HTTPException(status_code=400, detail="invalid_challenge")
        user_id = ch["user_id"]
        ip = _ip(request)

        # Reutilizamos tu FAILED_ATTEMPTS (de app/main.py)
        from app.main import _check_lockout, _register_failure, _register_success
        _check_lockout("biometric_login", ip)

        try:
            engine = BiometricEngine.get_instance()
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

        emb_key = get_embedding_key()
        if emb_key is None:
            raise HTTPException(
                status_code=400,
                detail="session_expired_unlock_vault_first",
            )

        liveness = LivenessDetector()
        query_emb = None
        for f_b64 in payload.frames_b64:
            img = _decode_frame(f_b64)
            dets = engine.detect(img)
            if not dets:
                continue
            best = max(dets, key=lambda d: d.confidence)
            liveness.process_frame(img, best.landmarks, best.pose_angles)
            emb = engine.get_embedding(img)
            if emb is not None:
                query_emb = emb

        if query_emb is None:
            _register_failure("biometric_login", ip)
            log_authentication_event(
                request=request, action="biometric_login_failure", outcome="failed",
                severity="MEDIUM",
                message="No face detected during biometric login",
                pid=0,
            )
            raise HTTPException(status_code=400, detail="no_face_detected")
        lres = liveness.finalize()
        if not lres.passed:
            _register_failure("biometric_login", ip)
            log_authentication_event(
                request=request, action="biometric_liveness_fail", outcome="failed",
                severity="HIGH",
                message=f"Liveness detection failed: {', '.join(lres.reasons)}",
                pid=0,
            )
            raise HTTPException(status_code=400, detail=f"liveness_failed:{lres.reasons}")

        try:
            vault = bstore.load(emb_key)
        except (ValueError, FileNotFoundError) as e:
            _register_failure("biometric_login", ip)
            raise HTTPException(status_code=400, detail=f"vault_error:{e}")

        candidates = [(e.id, np.asarray(e.embedding, dtype=np.float32)) for e in vault.embeddings]
        match = engine.match(query_emb, candidates)
        if not match.matched:
            _register_failure("biometric_login", ip)
            raise HTTPException(status_code=401, detail=f"face_not_recognized (score={match.best_score:.3f})")

        pre_auth = sm.create_pre_auth(vault.user_id, vault.username, ip)
        _register_success("biometric_login")

        # Establish vault cookie session: the embedding key and vault key material
        # is legitimately available on the server. Set the HttpOnly cookie so the
        # frontend can make authenticated /api/vault/* requests without sending passwords.
        from fastapi.responses import JSONResponse
        from app.main import set_session_cookie, SESSION_COOKIE_NAME
        from app.vault_session import VaultSession, set_session_cookie as vss_set_cookie

        # Create vault session with embedding key as stand-in for vault key
        session = VaultSession(
            session_id=secrets.token_urlsafe(32),
            vault_key=bytearray(emb_key),  # use embedding key as vault key stand-in
            vault_salt=b"",  # will be populated on first unlock via /api/vault/unlock
            embedding_key=bytearray(emb_key),
            user_id=vault.user_id,
            username=vault.username,
        )

        response = JSONResponse({
            "factor_passed": True,
            "liveness_score": lres.score,
            "pre_auth_token": pre_auth,
            "expires_at": time.time() + 30,
        })
        # Set vault session cookie indicating biometric authentication succeeded
        # The session will be fully established on /api/vault/unlock or subsequent calls
        vss_set_cookie(response, session)
        return response

    @app.post("/api/biometric/login/password", tags=["Biometric Auth"])
    def login_password(payload: LoginPasswordRequest, request: Request):
        sm = _ensure_session_manager(request)
        ip = _ip(request)
        pre = sm.verify_pre_auth(payload.pre_auth_token)
        if not pre or pre.get("type") != "pre_auth":
            raise HTTPException(status_code=400, detail="invalid_pre_auth_token")
        username = pre["username"]
        user_id = pre["user_id"]

        creds = _load_password_verifier(username)
        if not creds:
            raise HTTPException(status_code=400, detail="credentials_not_found")
        salt = bytes.fromhex(creds["salt_hex"])
        expected = bytes.fromhex(creds["verifier_hex"])

        master_key = derive_biometric_master_key(payload.master_password, salt)
        actual = _compute_verifier(master_key)
        if not constant_time_compare(actual, expected):
            from app.main import _register_failure
            _register_failure("biometric_login", ip)
            log_authentication_event(
                request=request, action="biometric_wrong_password", outcome="failed",
                severity="HIGH",
                message="Wrong biometric password provided",
                pid=0,
            )
            raise HTTPException(status_code=401, detail="wrong_password")

        pepper = get_or_create_pepper()
        embedding_key = derive_embedding_key(master_key, salt, pepper)
        set_embedding_key(embedding_key)

        sm.consume_pre_auth(payload.pre_auth_token)
        sid, sess = sm.create_session(
            user_id=user_id, username=username, ip=ip,
            factors=["face", "password"],
        )
        from app.main import _register_success
        _register_success("biometric_login")
        logger.warning(f"IP: {ip} - Login biométrico OK: {username}")
        return {
            "authenticated": True,
            "session_token": sid,
            "expires_at": sess.expires_at,
            "factors_verified": ["face", "password"],
        }

    @app.post("/api/biometric/logout", tags=["Biometric Auth"])
    def logout(request: Request,
               authorization: Annotated[str | None, Header()] = None):
        if not authorization:
            raise HTTPException(status_code=401, detail="missing_token")
        token = authorization.replace("Bearer ", "").strip()
        sm = _ensure_session_manager(request)
        sess = sm.get_session(token)
        if not sess:
            raise HTTPException(status_code=401, detail="invalid_session")
        sm.revoke(token)
        clear_biometrics_session()
        logger.info(f"IP: {_ip(request)} - Logout biométrico: {sess.username}")
        return {"revoked": True}

    @app.get("/api/biometric/health", tags=["Biometric Auth"])
    def health(request: Request):
        bstore = BiometricVaultStore()
        return {
            "enrolled": bstore.exists(),
            "integrity_ok": bstore.verify_integrity(),
            "model_loaded": BiometricEngine._instance is not None,
        }

    @app.post("/api/biometric/enroll/second_profile", tags=["Biometric Auth"])
    def enroll_second_profile(payload: EnrollFaceRequest, request: Request):
        # Verifica que la sesión biométrica ya esté desbloqueada por el Perfil 1
        emb_key = get_embedding_key()
        if not emb_key:
            raise HTTPException(status_code=401, detail="Debes desbloquear la bóveda primero para agregar un perfil.")

        bstore = BiometricVaultStore()
        vault = bstore.load(emb_key)

        # Limitar a máximo 2 perfiles (asumiendo ~8 fotos por perfil)
        if len(vault.embeddings) >= 16:
            raise HTTPException(status_code=400, detail="Límite máximo de 2 perfiles alcanzado.")

        engine = BiometricEngine.get_instance()
        new_embeddings = []
        for f_b64 in payload.frames_b64:
            img = _decode_frame(f_b64)
            emb = engine.get_embedding(img)
            if emb is not None:
                new_embeddings.append(emb)

        if len(new_embeddings) < 3:
            raise HTTPException(status_code=400, detail="No se detectó el rostro claramente.")

        # Guardar la biometría del Perfil 2 en la misma bóveda
        # NOTA: liveness/quality no se re-evalúan aquí; se marcan como 0.0
        # para indicar que no se realizó un check de liveness independiente,
        # diferentemente al enroll/face que sí verifica liveness consecutivo.
        stored = [
            StoredEmbedding(
                id=f"profile2_{int(time.time()*1e6)}_{i}",
                embedding=emb.tolist(),
                captured_at=time.time(),
                challenge_id=payload.challenge_id,
                liveness_score=0.0,
                quality=0.0,
                source="profile_2"
            )
            for i, emb in enumerate(new_embeddings[:8])
        ]
        bstore.add_embeddings(emb_key, stored)
        logger.info(f"IP: {_ip(request)} - Perfil secundario agregado con éxito.")
        return {"status": "success", "message": "Segundo perfil guardado. Ambos pueden desbloquear la bóveda."}