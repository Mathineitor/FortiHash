import os
import time
import logging
from logging.handlers import RotatingFileHandler
from fastapi import FastAPI, HTTPException, status, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from typing import List, Optional
from pathlib import Path
from port_analyzer.api import register_port_routes



from app.FortiHash import (
    generate_secure_password,
    encrypt_vault_data,
    decrypt_vault_data,
)
from app.analyzer import analyze_strength, check_pwned_k_anonymity

app = FastAPI(
    title="FortiHash API",
    description="(Backend)API local para generación, análisis y almacenamiento seguro de contraseñas.",
    version="2.0.0"
)
register_port_routes(app)

# Ruta del archivo de persistencia cifrada
BASE_DIR = Path(__file__).resolve().parent
VAULT_FILE = BASE_DIR / "vault.enc"

print(f"[FortiHash] Usando vault en: {os.path.abspath(VAULT_FILE)}")

# ------------------------------------------------------------------
# Configuración del Sistema de Auditoría (Backups y Ruta Externa)
# ------------------------------------------------------------------
# 1. Crear directorio oculto en la carpeta del usuario del SO (Fuera del proyecto)

USER_HOME = Path.home()
LOG_DIR = USER_HOME / ".fortihash" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True) # Crea las carpetas si no existen
LOG_FILE = LOG_DIR / "audit.log"
print(f"[FortiHash] Guardando logs de auditoría en: {LOG_FILE}")

# 2. Configurar el rotador de archivos (Backup automático)
log_formatter = logging.Formatter(
    fmt="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
# Máximo 5 MB por archivo, guarda hasta 5 backups (audit.log.1, audit.log.2, etc.)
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
    
# ------------------------------------------------------------------
# Lógica de Bloqueos (FAILED_ATTEMPTS)
# ------------------------------------------------------------------
# Contador de intentos fallidos por tipo de acción...


logging.basicConfig(
    filename="audit.log",
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("FortiHashAudit")

# Contador de intentos fallidos por tipo de acción
FAILED_ATTEMPTS = {
    "unlock": {"count": 0, "locked_until": 0.0},
    "change_master": {"count": 0, "locked_until": 0.0},
}
LOCKOUT_BASE_SECONDS = 30  # 30s, luego 60s, luego 120s...

def _check_lockout(key: str, ip: str = "Desconocida"):
    state = FAILED_ATTEMPTS[key]
    now = time.time()
    if state["locked_until"] > now:
        remaining = int(state["locked_until"] - now)
        logger.warning(f"IP: {ip} - Bloqueo activo para '{key}'. Reintento denegado. Faltan {remaining}s.")
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados intentos fallidos. Intenta de nuevo en {remaining} segundos."
        )

def _register_failure(key: str, ip: str = "Desconocida"):
    state = FAILED_ATTEMPTS[key]
    state["count"] += 1
    logger.error(f"IP: {ip} - Fallo de autenticación en '{key}' (Intento {state['count']}).")
    if state["count"] % 3 == 0:
        level = state["count"] // 3
        duration = LOCKOUT_BASE_SECONDS * (2 ** (level - 1))
        state["locked_until"] = time.time() + duration
        logger.warning(f"IP: {ip} - 🚨 Sistema bloqueado temporalmente por {duration} segundos para la acción '{key}'.")

def _register_success(key: str):
    FAILED_ATTEMPTS[key] = {"count": 0, "locked_until": 0.0}


# ------------------------------------------------------------------
# Esquemas Pydantic para Validación Estricta de Entradas
# ------------------------------------------------------------------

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
    master_password: str = Field(..., min_length=6, description="Clave maestra")
    items: List[VaultItem]


class VaultUnlockRequest(BaseModel):
    master_password: str = Field(..., min_length=6, description="Clave maestra")
    
class ChangeMasterKeyRequest(BaseModel):
    old_master_password: str = Field(..., min_length=6, description="Clave maestra actual")
    new_master_password: str = Field(..., min_length=6, description="Nueva clave maestra")
    
class VaultCreateRequest(BaseModel):
    master_password: str = Field(..., min_length=6, description="Nueva clave maestra")


# ------------------------------------------------------------------
# Endpoints de la API REST
# ------------------------------------------------------------------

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
    logger.info(f"IP: {request.client.host} - Análisis de contraseña (Entropía: {analysis['entropy_bits']} bits, Brechas: {pwned_count}).")
    return analysis

@app.post("/api/vault/unlock")
def api_unlock_vault(payload: VaultUnlockRequest, request: Request):
    _check_lockout("unlock", request.client.host)
    if not os.path.exists(VAULT_FILE):
        _register_success("unlock")
        logger.info(f"IP: {request.client.host} - Intento de desbloqueo en bóveda inexistente.")
        return {"status": "empty", "items": []}
    try:
        with open(VAULT_FILE, "rb") as f:
            encrypted_bytes = f.read()
        items = decrypt_vault_data(payload.master_password, encrypted_bytes)
        _register_success("unlock")
        logger.info(f"IP: {request.client.host} - Bóveda desbloqueada exitosamente.")
        return {"status": "success", "items": items}
    except ValueError as e:
        _register_failure("unlock", request.client.host)
        raise HTTPException(status_code=401, detail=str(e))

@app.post("/api/vault/save")
def api_save_vault(payload: VaultSaveRequest, request: Request):
    data_dict = [item.dict() for item in payload.items]
    encrypted_bytes = encrypt_vault_data(payload.master_password, data_dict)
    try:
        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted_bytes)
        logger.info(f"IP: {request.client.host} - Bóveda actualizada y cifrada ({len(data_dict)} registros).")
        return {"status": "success", "message": "Bóveda cifrada y guardada correctamente."}
    except Exception as e:
        logger.critical(f"IP: {request.client.host} - ERROR CRÍTICO al guardar la bóveda: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/vault/change-master")
def api_change_master(payload: ChangeMasterKeyRequest, request: Request):
    _check_lockout("change_master", request.client.host)
    if not os.path.exists(VAULT_FILE):
        encrypted_bytes = encrypt_vault_data(payload.new_master_password, [])
        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted_bytes)
        _register_success("change_master")
        logger.info(f"IP: {request.client.host} - Bóveda creada con nueva clave maestra desde cambio.")
        return {"status": "success", "message": "Nueva contraseña maestra configurada."}

    try:
        with open(VAULT_FILE, "rb") as f:
            encrypted_bytes = f.read()
        items = decrypt_vault_data(payload.old_master_password, encrypted_bytes)

        new_encrypted_bytes = encrypt_vault_data(payload.new_master_password, items)
        with open(VAULT_FILE, "wb") as f:
            f.write(new_encrypted_bytes)
        _register_success("change_master")
        logger.warning(f"IP: {request.client.host} - Contraseña maestra reemplazada y bóveda re-cifrada.")
        return {"status": "success", "message": "Contraseña maestra actualizada y bóveda re-cifrada."}
    except ValueError:
        _register_failure("change_master", request.client.host)
        raise HTTPException(status_code=401, detail="La contraseña maestra actual es incorrecta.")

@app.delete("/api/vault/clear")
def api_clear_vault(request: Request):
    if os.path.exists(VAULT_FILE):
        os.remove(VAULT_FILE)
        logger.warning(f"IP: {request.client.host} - 🚨 Bóveda eliminada permanentemente del sistema.")
    FAILED_ATTEMPTS["unlock"] = {"count": 0, "locked_until": 0.0}
    FAILED_ATTEMPTS["change_master"] = {"count": 0, "locked_until": 0.0}
    return {"status": "success", "message": "Bóveda eliminada por completo."}

@app.get("/api/vault/status")
def api_vault_status(request: Request):
    exists = os.path.exists(VAULT_FILE)
    return {"exists": exists}

@app.post("/api/vault/create")
def api_create_vault(payload: VaultCreateRequest, request: Request):
    if os.path.exists(VAULT_FILE):
        logger.warning(f"IP: {request.client.host} - Intento fallido de crear bóveda (Ya existe).")
        raise HTTPException(status_code=400, detail="Ya existe una bóveda. Usa 'Desbloquear' en su lugar.")

    encrypted_bytes = encrypt_vault_data(payload.master_password, [])
    with open(VAULT_FILE, "wb") as f:
        f.write(encrypted_bytes)
    logger.info(f"IP: {request.client.host} - Nueva bóveda creada exitosamente.")
    return {"status": "success", "message": "Bóveda creada correctamente."}

if os.path.exists("app/static"):
    app.mount("/static", StaticFiles(directory="app/static"), name="static")
    @app.get("/")
    def read_index():
        return FileResponse("app/static/index.html")