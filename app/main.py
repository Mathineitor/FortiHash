import os
import time
import logging
import secrets
from logging.handlers import RotatingFileHandler
from fastapi import FastAPI, HTTPException, status, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import List, Optional
from pathlib import Path

from app.vault_session import (
    get_vault_session_store,
    get_active_vault_session,
    get_active_vault_key,
    set_session_cookie,
    clear_session_cookie,
    SESSION_COOKIE_NAME,
)
from app.FortiHash import (
    generate_secure_password,
    encrypt_vault_data,
    decrypt_vault_data,
    derive_key,
    derive_vault_key,
    new_vault_salt,
    is_gcm_vault,
    _parse_header,
    encrypt_vault_data_with_key,
    decrypt_vault_data_with_key,
)
from app.analyzer import analyze_strength, check_pwned_k_anonymity
from app.security_events import (
    log_authentication_event, log_rate_limit_block, log_liveness_failure,
    log_hibp_breach_check, log_fim_change, log_event,
)
from port_analyzer.api import register_port_routes
from integrity_validator.api import register_integrity_routes

from biometric_auth.sessions import init_serializer


# ============================================================
# 1) App + rutas base
# ============================================================
app = FastAPI(
    title="FortiHash API",
    description="(Backend)API local para generación, análisis y almacenamiento seguro de contraseñas.",
    version="2.0.0"
)
register_port_routes(app)
register_integrity_routes(app)


# ============================================================
# 2) Logger (se define ANTES del bloque biométrico)
# ============================================================
try:
    USER_HOME = Path.home()
    LOG_DIR = USER_HOME / ".fortihash" / "logs"
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_FILE = LOG_DIR / "audit.log"
except OSError:
    LOG_FILE = Path("audit.log")
print(f"[FortiHash] Guardando logs de auditoría en: {LOG_FILE}")

log_formatter = logging.Formatter(
    fmt="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
file_handler = RotatingFileHandler(
    filename=LOG_FILE,
    maxBytes=5 * 1024 * 1024,
    backupCount=5,
    encoding="utf-8"
)
file_handler.setFormatter(log_formatter)

logger = logging.getLogger("FortiHashAudit")
logger.setLevel(logging.INFO)
if not logger.handlers:
    logger.addHandler(file_handler)

# También configurar logging básico (tu línea original)
logging.basicConfig(
    filename="audit.log",
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("FortiHashAudit")


# ============================================================
# 3) Biometric Auth (FortiHash patch — biometric_auth/)
#    AHORA VA DESPUÉS DEL LOGGER, no antes
# ============================================================
from biometric_auth.middleware import (
    SecurityHeadersMiddleware as _SHM,
    CSRFMiddleware as _CSRF,
    LocalhostOnlyMiddleware as _LHM,
    BiometricSessionMiddleware as _BSM,
)
from biometric_auth.router import register_biometric_routes as _reg_bio
from biometric_auth.vault import (
    unlock_biometrics_with_master_password,
    update_biometrics_master_password,
    clear_biometrics_session,
    set_active_master_password,
)

app.add_middleware(_SHM)
app.add_middleware(_CSRF)
app.add_middleware(_BSM)
app.add_middleware(_LHM)
_reg_bio(app)
logger.info("[FortiHash] Módulo biométrico activo en /api/biometric/*")


# ============================================================
# 4) Vault path
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
VAULT_FILE = BASE_DIR / "vault.enc"
print(f"[FortiHash] Usando vault en: {os.path.abspath(VAULT_FILE)}")


# ============================================================
# 5) Inicialización de inicio (Startup) y Lógica de Bloqueos
# ============================================================
@app.on_event("startup")
async def startup_event():
    # Inicializa el generador de sesiones seguras biométricas
    # Secreto efímero: 32 bytes generados dinámicamente en cada arranque
    init_serializer(secrets.token_bytes(32))

FAILED_ATTEMPTS = {
    "unlock": {"count": 0, "locked_until": 0.0},
    "change_master": {"count": 0, "locked_until": 0.0},
    "biometric_login": {"count": 0, "locked_until": 0.0},  # NUEVO para biometría
}
LOCKOUT_BASE_SECONDS = 30


def _check_lockout(key: str, ip: str = "Desconocida"):
    from app.security_events import log_authentication_event
    state = FAILED_ATTEMPTS[key]
    now = time.time()
    if state["locked_until"] > now:
        remaining = int(state["locked_until"] - now)
        log_authentication_event(
            request=None, action="lockout_trigger", outcome="blocked",
            severity="CRITICAL",
            message=f"Bloqueo activo para '{key}'. Faltan {remaining}s.",
            pid=0,
        )
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados intentos fallidos. Intenta de nuevo en {remaining} segundos."
        )


def _register_failure(key: str, ip: str = "Desconocida"):
    from app.security_events import log_authentication_event
    state = FAILED_ATTEMPTS[key]
    state["count"] += 1
    log_authentication_event(
        request=None, action="auth_failure", outcome="failed",
        severity="MEDIUM",
        message=f"Fallo de autenticación en '{key}' (Intento {state['count']}).",
        pid=0,
    )
    if state["count"] % 3 == 0:
        level = state["count"] // 3
        duration = LOCKOUT_BASE_SECONDS * (2 ** (level - 1))
        state["locked_until"] = time.time() + duration
        log_authentication_event(
            request=None, action="lockout_escalation", outcome="blocked",
            severity="CRITICAL",
            message=f"Sistema bloqueado temporalmente por {duration}s para '{key}'.",
            pid=0,
        )


def _register_success(key: str):
    FAILED_ATTEMPTS[key] = {"count": 0, "locked_until": 0.0}


# ============================================================
# 6) Esquemas Pydantic
# ============================================================
class GenerateRequest(BaseModel):
    length: int = Field(default=16, ge=8, le=128, description="Longitud entre 8 y 128")
    use_digits: bool = True
    use_symbols: bool = True
    use_uppercase: bool = True


class AnalyzeRequest(BaseModel):
    password: str = Field(..., min_length=1, description="Contraseña a analizar")


class VaultItem(BaseModel):
    service: str = Field(..., min_length=1, description="Nombre del servicio")
    username: str = Field(..., min_length=1, description="Correo o usuario asociado")
    password: str = Field(..., min_length=1, description="Contraseña guardada")
    description: Optional[str] = Field(default="", description="Notas o descripción")


class VaultSaveRequest(BaseModel):
    items: List[VaultItem]


class VaultUnlockRequest(BaseModel):
    master_password: Optional[str] = Field(None, min_length=1, description="Opcional: clave maestra")


class ChangeMasterKeyRequest(BaseModel):
    old_master_password: str = Field(..., min_length=6, description="Clave maestra actual")
    new_master_password: str = Field(..., min_length=6, description="Nueva clave maestra")


class VaultCreateRequest(BaseModel):
    master_password: str = Field(..., min_length=6, description="Clave maestra para crear la bóveda nueva")


# ============================================================
# 7) Endpoints de la Bóveda con Sesiones Zero-Knowledge
# ============================================================
@app.post("/api/generate")
def api_generate_password(payload: GenerateRequest, request: Request):
    try:
        pwd = generate_secure_password(
            length=payload.length,
            use_digits=payload.use_digits,
            use_symbols=payload.use_symbols,
            use_uppercase=payload.use_uppercase
        )
        logger.info(f"IP: {request.client.host} - Contraseña generada (Longitud: {payload.length}).")
        return {"password": pwd}
    except ValueError as e:
        logger.warning(f"IP: {request.client.host} - Error en generación: {str(e)}")
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/analyze")
def api_analyze_password(payload: AnalyzeRequest, request: Request):
    analysis = analyze_strength(payload.password)
    pwned_count = check_pwned_k_anonymity(payload.password)
    analysis["pwned_count"] = pwned_count
    from app.security_events import log_hibp_breach_check
    log_hibp_breach_check(
        request=request,
        password_hash=payload.password,
        breach_count=pwned_count,
        threshold_reached=pwned_count > 3,
    )
    logger.info(f"IP: {request.client.host} - Análisis de contraseña (Entropía: {analysis['entropy_bits']} bits, Brechas: {pwned_count}).")
    return analysis


@app.post("/api/vault/unlock")
def api_unlock_vault(request: Request, payload: VaultUnlockRequest = None):
    _check_lockout("unlock", request.client.host)
    try:
        if payload and payload.master_password:
            # Si se provee master_password directamente, derivamos y creamos sesión
            if not os.path.exists(VAULT_FILE):
                _register_success("unlock")
                return {"status": "empty", "items": []}
            with open(VAULT_FILE, "rb") as f:
                encrypted_bytes = f.read()
            from app.FortiHash import _parse_header, derive_vault_key
            salt, _, _ = _parse_header(encrypted_bytes)
            vault_key = derive_vault_key(payload.master_password, salt)
            try:
                items = decrypt_vault_data_with_key(vault_key, encrypted_bytes)
            except ValueError as e:
                _register_failure("unlock", request.client.host)
                log_authentication_event(
                    request=request, action="vault_unlock", outcome="failed",
                    severity="HIGH", message="Contraseña maestra incorrecta al desbloquear."
                )
                raise HTTPException(status_code=401, detail=str(e))
            store = get_vault_session_store(request)
            session = store.create(vault_key=vault_key, vault_salt=salt, username=None, user_id=None)
            _register_success("unlock")
            try:
                log_event(
                    event_category="vault",
                    event_action="vault_unlock",
                    event_outcome="SUCCESS",
                    severity="MEDIUM",
                    source_ip=request.client.host,
                    message="Vault unlocked successfully (master password)",
                    request=request,
                )
            except Exception:
                pass
            response = JSONResponse({"status": "success", "items": items})
            set_session_cookie(response, session)
            return response

        session = get_active_vault_session(request)
        # Read the persistent vault file and decrypt with the session's key+salt
        if not os.path.exists(VAULT_FILE):
            _register_success("unlock")
            logger.info(f"IP: {request.client.host} - Intento de desbloqueo en bóveda inexistente.")
            return {"status": "empty", "items": []}

        with open(VAULT_FILE, "rb") as f:
            encrypted_bytes = f.read()

        items = decrypt_vault_data_with_key(session.vault_key, encrypted_bytes)
        _register_success("unlock")
        log_authentication_event(
            request=request, action="vault_unlock", outcome="success",
            severity="MEDIUM", message="Bóveda desbloqueada exitosamente."
        )
        logger.info(f"IP: {request.client.host} - Bóveda desbloqueada exitosamente.")

        # Register SIEM event
        try:
            from app.security_events import log_event
            log_event(
                event_category="vault",
                event_action="vault_unlock",
                event_outcome="SUCCESS",
                severity="MEDIUM",
                source_ip=request.client.host,
                message="Vault unlocked successfully",
                request=request,
            )
        except Exception:
            pass

        # Establish vault cookie session - the key material is now legitimately available
        # in server session; set the HttpOnly cookie so JS cannot exfiltrate the key.
        response = JSONResponse({"status": "success", "items": items})
        set_session_cookie(response, session)
        return response
    except ValueError as e:
        _register_failure("unlock", request.client.host)
        raise HTTPException(status_code=401, detail=str(e))


@app.post("/api/vault/save")
def api_save_vault(payload: VaultSaveRequest, request: Request):
    # Get the active vault key from the session (no master_password in body)
    try:
        session = get_active_vault_session(request)
    except HTTPException:
        raise HTTPException(status_code=401, detail="vault_locked_or_session_expired")

    # Read the vault file to get salt for re-encrypting with session key
    if not os.path.exists(VAULT_FILE):
        # Create new vault if none exists (first save after create)
        encrypted_bytes = encrypt_vault_data_with_key(
            session.vault_key,
            session.vault_salt,
            [item.model_dump() for item in payload.items]
        )
        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted_bytes)
        try:
            from app.security_events import log_event
            log_event(
                event_category="vault",
                event_action="vault_save",
                event_outcome="SUCCESS",
                severity="MEDIUM",
                source_ip=request.client.host,
                message=f"Bóveda creada y guardada ({len(payload.items)} registros).",
                request=request,
            )
        except Exception:
            pass
        logger.info(f"IP: {request.client.host} - Nueva bóveda creada y guardada sesión.")
        return {"status": "success", "message": "Bóveda creada y guardada correctamente."}

    with open(VAULT_FILE, "rb") as f:
        encrypted_bytes = f.read()

    # Decrypt with current session key to get existing items
    try:
        existing_items = decrypt_vault_data_with_key(session.vault_key, encrypted_bytes)
    except ValueError:
        raise HTTPException(status_code=401, detail="Contraseña maestra incorrecta o datos alterados.")

    # Merge existing items with new items from payload
    # El frontend ya envía la lista completa, usamos los nuevos.
    new_items = [item.model_dump() for item in payload.items]
    merged_items = new_items

    # Re-encrypt with session key and the vault's stable salt
    new_encrypted_bytes = encrypt_vault_data_with_key(
        session.vault_key,
        session.vault_salt,
        merged_items
    )
    with open(VAULT_FILE, "wb") as f:
        f.write(new_encrypted_bytes)

    logger.info(f"IP: {request.client.host} - Bóveda guardada sesión ({len(merged_items)} registros).")
    try:
        from app.security_events import log_event
        log_event(
            event_category="vault",
            event_action="vault_save",
            event_outcome="SUCCESS",
            severity="MEDIUM",
            source_ip=request.client.host,
            message=f"Bóveda guardada con {len(merged_items)} registros",
            request=request,
        )
    except Exception:
        pass
    return {"status": "success", "message": "Bóveda guardada sesión."}


@app.post("/api/vault/change-master")
def api_change_master(request: Request, payload: ChangeMasterKeyRequest):
    _check_lockout("change_master", request.client.host)
    # Authenticate via session - get current vault key and salt
    try:
        session = get_active_vault_session(request)
    except HTTPException:
        raise HTTPException(status_code=401, detail="vault_locked_or_session_expired")

    if not os.path.exists(VAULT_FILE):
        # No vault yet; derive new key from old password and create with new salt
        new_salt = new_vault_salt()
        vault_key = derive_vault_key(payload.old_master_password, new_salt)
        encrypted_bytes = encrypt_vault_data_with_key(vault_key, new_salt, [])
        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted_bytes)
        # Create new session with derived key
        store = get_vault_session_store(request)
        session = store.create(
            vault_key=vault_key,
            vault_salt=new_salt,
            username=None,
            user_id=None,
        )
        response = JSONResponse({"status": "success", "message": "Contraseña maestra cambiada y bóveda creada."})
        set_session_cookie(response, session)
        _register_success("change_master")
        logger.warning(f"IP: {request.client.host} - Contraseña maestra cambiada (vault nuevo).")
        return response

    # Read encrypted vault file before decrypting
    encrypted_bytes = open(VAULT_FILE, "rb").read()
    # Decrypt with current session key to verify old password
    try:
        existing_items = decrypt_vault_data_with_key(session.vault_key, encrypted_bytes)
    except ValueError:
        _register_failure("change_master", request.client.host)
        raise HTTPException(status_code=401, detail="La contraseña maestra actual es incorrecta.")

    # Validate old_master_password against current vault
    if existing_items is not None and len(existing_items) > 0:
        update_biometrics_master_password(payload.old_master_password, payload.new_master_password)

    # Derive new key from new password and new salt
    new_salt = new_vault_salt()
    new_vault_key = derive_vault_key(payload.new_master_password, new_salt)

    # Re-encrypt with new key + new salt
    new_encrypted_bytes = encrypt_vault_data_with_key(new_vault_key, new_salt, existing_items)
    with open(VAULT_FILE, "wb") as f:
        f.write(new_encrypted_bytes)

    # Update the session to use new key+salt
    session.vault_key = new_vault_key
    session.vault_salt = new_salt

    # Create updated session in store
    store = get_vault_session_store(request)
    store.destroy(session.session_id)
    session = store.create(
        vault_key=new_vault_key,
        vault_salt=new_salt,
        username=None,
        user_id=None,
    )

    response = JSONResponse({"status": "success", "message": "Contraseña maestra actualizada y bóveda re-cifrada con nuevo salt."})
    set_session_cookie(response, session)
    _register_success("change_master")
    logger.warning(f"IP: {request.client.host} - Contraseña maestra rota y bóveda re-cifrada con nueva clave+salt.")
    return response


@app.delete("/api/vault/clear")
def api_clear_vault(request: Request):
    # Fail-closed: require valid vault session backend-side before deleting vault.enc and biometric files
    try:
        get_active_vault_session(request)
    except HTTPException:
        raise HTTPException(status_code=401, detail="Authentication required: valid vault session needed")

    if os.path.exists(VAULT_FILE):
        os.remove(VAULT_FILE)
        logger.warning(f"IP: {request.client.host} - 🚨 Bóveda eliminada permanentemente del sistema.")

    # Limpiar también archivos de la bóveda biométrica para evitar desincronización
    bio_files = ["biometric_vault.enc", "biometric_vault.meta", "biometric_password_verifier.json"]
    for bio_file in bio_files:
        if os.path.exists(bio_file):
            try:
                os.remove(bio_file)
                logger.info(f"IP: {request.client.host} - Archivo biométrico '{bio_file}' eliminado.")
            except OSError as e:
                logger.error(f"IP: {request.client.host} - Error eliminando '{bio_file}': {e}")

    FAILED_ATTEMPTS["unlock"] = {"count": 0, "locked_until": 0.0}
    FAILED_ATTEMPTS["change_master"] = {"count": 0, "locked_until": 0.0}
    FAILED_ATTEMPTS["biometric_login"] = {"count": 0, "locked_until": 0.0}
    clear_biometrics_session()

    # Register SIEM event
    try:
        log_event(
            event_category="vault",
            event_action="vault_delete",
            event_outcome="SUCCESS",
            severity="HIGH",
            source_ip=request.client.host,
            message="Vault deleted permanently",
            request=request,
        )
    except Exception:
        pass

    return {"status": "success", "message": "Bóveda eliminada por completo."}


@app.get("/api/vault/status")
def api_vault_status(request: Request):
    exists = os.path.exists(VAULT_FILE)
    return {"exists": exists}


@app.post("/api/vault/lock")
def api_lock_vault(request: Request):
    """Destroy vault session immediately, zeroize bytearray in RAM, clear cookie."""
    _check_lockout("unlock", request.client.host)
    try:
        session = get_active_vault_session(request)
    except HTTPException:
        # Already locked or expired
        response = JSONResponse({"status": "already_locked", "message": "Session already locked or expired"})
        clear_session_cookie(response)
        return response

    # Zeroize the vault key and embedding key in RAM
    session.destroy()

    # Clear the session cookie
    response = JSONResponse({"status": "locked", "message": "Vault session destroyed"})
    clear_session_cookie(response)

    # Register SIEM event
    try:
        log_event(
            event_category="vault",
            event_action="vault_lock",
            event_outcome="SUCCESS",
            severity="LOW",
            source_ip=request.client.host,
            message="Vault locked and key zeroized",
            request=request,
        )
    except Exception:
        pass

    logger.warning(f"IP: {request.client.host} - Vault session locked and key zeroized.")
    return response


@app.get("/api/vault/item/{index}")
def api_get_vault_item(index: int, request: Request):
    """Retrieve vault item by index, including password for copyCredential()."""
    try:
        session = get_active_vault_session(request)
    except HTTPException:
        raise HTTPException(status_code=401, detail="vault_locked_or_session_expired")

    if not os.path.exists(VAULT_FILE):
        raise HTTPException(status_code=404, detail="No items in vault")

    with open(VAULT_FILE, "rb") as f:
        encrypted_bytes = f.read()

    items = decrypt_vault_data_with_key(session.vault_key, encrypted_bytes)

    if index < 0 or index >= len(items):
        raise HTTPException(status_code=404, detail="Item index out of range")

    item = items[index]
    log_event(
        event_category="vault",
        event_action="vault_item_view",
        event_outcome="SUCCESS",
        severity="MEDIUM",
        source_ip=request.client.host,
        message=f"Vault item viewed: index={index}",
        request=request,
    )
    return {
        "index": index,
        "service": item.get("service", ""),
        "username": item.get("username", ""),
        "password": item.get("password", ""),
        "description": item.get("description", ""),
    }


@app.post("/api/vault/create")
def api_create_vault(request: Request, payload: VaultCreateRequest):
    # Create a new empty vault with a fresh salt and session-based key derivation.
    # The master_password is used once to derive the vault key; stored in server
    # session linked to HttpOnly cookie. No master_password sent in subsequent requests.

    if os.path.exists(VAULT_FILE):
        logger.warning(f"IP: {request.client.host} - Intento fallido de crear bóveda (Ya existe).")
        raise HTTPException(status_code=400, detail="Ya existe una bóveda. Usa 'Desbloquear' en su lugar.")

    new_salt = new_vault_salt()
    # Derive the vault key from the master password + fresh salt
    vault_key = derive_vault_key(payload.master_password, new_salt)

    # Create empty vault encrypted with the new key+salt
    encrypted_bytes = encrypt_vault_data_with_key(vault_key, new_salt, [])
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted_bytes)

    # Create vault session registered in server-side store
    store = get_vault_session_store(request)
    session = store.create(
        vault_key=vault_key,
        vault_salt=new_salt,
        username=None,
        user_id=None,
    )
    # Set HttpOnly cookie so JS cannot exfiltrate the key
    response = JSONResponse({"status": "success", "message": "Bóveda creada correctamente (vacía)."})
    set_session_cookie(response, session)

    # Register SIEM event
    try:
        log_event(
            event_category="vault",
            event_action="vault_create",
            event_outcome="SUCCESS",
            severity="MEDIUM",
            source_ip=request.client.host,
            message="Vault created",
            request=request,
        )
    except Exception:
        pass

    return response


# ============================================================
# 8) Static files
# ============================================================
if os.path.exists("app/static"):
    app.mount("/static", StaticFiles(directory="app/static"), name="static")

    @app.get("/")
    def read_index():
        return FileResponse("app/static/index.html")
# ============================================================
# 9) SIEM: endpoint de eventos de seguridad
# ============================================================
EVENTS_CACHE = []  # memoria en memoria; en producción leería el JSONL


def _load_recent_events(limit: int = 50) -> list:
    """Carga los últimos eventos desde logs/security_events.jsonl."""
    import json as _json
    from pathlib import Path

    jsonl_path = Path(__file__).resolve().parent.parent / "logs" / "security_events.jsonl"
    events = []
    if not jsonl_path.exists():
        return events
    try:
        with open(str(jsonl_path), "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = _json.loads(line)
                    events.append(ev)
                except _json.JSONDecodeError:
                    continue
    except Exception:
        return events
    # Ordenar del más reciente al más antiguo y limitar
    events.sort(key=lambda e: e.get("@timestamp", ""), reverse=True)
    return events[:limit]


@app.get("/api/system/security-events", tags=["Sistemas"])
def api_system_security_events(limit: int = 50):
    """Últimos eventos del sistema en formato ECS/JSONL."""
    events = _load_recent_events(limit)
    return {"events": events, "count": len(events)}
