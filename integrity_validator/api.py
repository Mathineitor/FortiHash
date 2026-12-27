"""
Endpoints FastAPI para el Validador de Integridad.
"""

import base64
import json
import logging
import os
import hashlib
from dataclasses import dataclass, asdict
from fastapi import Request, HTTPException, status
from pydantic import BaseModel, Field
from pathlib import Path

from .validator import validate_file
from .algorithms import normalize_hash
from app.security_events import log_fim_change

# Baseline path: can be overridden via environment variable for test isolation
BASELINE_PATH = Path(os.getenv("FORTIHASH_BASELINE_PATH", Path(__file__).parent.parent / "fim_baseline.json"))

logger = logging.getLogger("fortihash.integrity")


class ValidateRequest(BaseModel):
    """Request para validar archivo (modo fallback)."""
    file_bytes_b64: str = Field(..., description="Archivo en base64")
    expected_hash: str = Field(..., min_length=8, description="Hash esperado")


@dataclass
class FIMBaselineEntry:
    ruta: str
    sha256: str
    permisiones_octal: str
    timestamp: float


class BaselineSaveRequest(BaseModel):
    ruta: str = Field(..., description="Ruta absoluta del archivo o directorio a vigilar")


class BaselineDeleteRequest(BaseModel):
    ruta: str = Field(..., description="Ruta absoluta a eliminar del baseline")


class BaselineListResponse(BaseModel):
    rutas: list[str]
    count: int


class CompareRequest(BaseModel):
    expected_hash: str = Field(..., min_length=8, description="Hash esperado")
    computed_hash: str = Field(..., min_length=8, description="Hash computado")
    algorithm: str = Field(..., description="Algoritmo de hashing (ej: sha256)")


class FIMAuditResult(BaseModel):
    estado: str  # OK, MODIFIED, PERMISSIONS_CHANGED, MISSING
    ruta: str
    sha256_anterior: str | None = None
    sha256_nuevo: str | None = None
    permisiones_anteriores: str | None = None
    permisiones_nuevas: str | None = None
    mensaje: str


def _file_exists(ruta: str) -> bool:
    """Verifica si una ruta existe en el sistema de archivos."""
    return Path(ruta).exists()


def _compute_file_sha256(ruta: str) -> str:
    """Calcula el hash SHA-256 de un archivo."""
    sha256_hash = hashlib.sha256()
    with open(ruta, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def _get_file_permissions_octal(ruta: str) -> str:
    """Devuelve las permisos de un archivo en formato octal."""
    try:
        perms = oct(os.stat(ruta).st_mode & 0o777)
        return perms
    except Exception:
        return "0000"


def _load_baseline() -> dict:
    """Carga el baseline desde el archivo JSON persistente."""
    try:
        with open(BASELINE_PATH, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_baseline(baseline: dict):
    """Guarda el baseline en el archivo JSON persistente."""
    with open(BASELINE_PATH, "w") as f:
        json.dump(baseline, f, indent=2)


def register_integrity_routes(app):

    @app.post("/api/integrity/validate", tags=["Integridad de Archivos"])
    def api_validate(payload: ValidateRequest, request: Request):
        """FALLBACK: recibe archivo completo en base64. Solo para testing."""
        MAX_SIZE = 50 * 1024 * 1024
        try:
            file_bytes = base64.b64decode(payload.file_bytes_b64)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Base64 inválido: {e}")

        if len(file_bytes) > MAX_SIZE:
            raise HTTPException(
                status_code=413,
                detail=f"Archivo demasiado grande ({len(file_bytes)} bytes). "
                       f"Máximo permitido: {MAX_SIZE}. "
                       f"Calcula el hash en el frontend y usa /api/integrity/compare."
            )

        try:
            result = validate_file(file_bytes, payload.expected_hash)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

        logger.info(
            f"IP: {request.client.host} - Validación {result.algorithm}: "
            f"{'OK' if result.is_valid else 'FALLO'} ({len(file_bytes)} bytes)"
        )
        return result.to_dict()

    @app.post("/api/integrity/compare", tags=["Integridad de Archivos"])
    def api_compare(payload: CompareRequest, request: Request):
        """LIVIANO: compara dos hashes ya calculados (recomendado)."""
        expected = normalize_hash(payload.expected_hash)
        computed = normalize_hash(payload.computed_hash)
        is_valid = (expected == computed)

        logger.info(
            f"IP: {request.client.host} - Comparación {payload.algorithm}: "
            f"{'COINCIDE' if is_valid else 'DIFIERE'}"
        )

        return {
            "is_valid": is_valid,
            "algorithm": payload.algorithm,
            "expected_hash": expected,
            "computed_hash": computed,
            "message": (
                "✅ Integridad verificada."
                if is_valid else
                "❌ Los hashes NO coinciden. El archivo fue modificado."
            ),
        }

    @app.get("/api/integrity/algorithms", tags=["Integridad de Archivos"])
    def api_list_algorithms():
        from .algorithms import _ALGORITHM_TABLE
        return {
            "algorithms": [
                {
                    "name": info.name,
                    "hex_length": info.hex_length,
                    "web_crypto_supported": info.web_crypto_supported,
                    "security_level": info.security_level,
                }
                for info in _ALGORITHM_TABLE.values()
            ],
            "recommendation": "sha256",
        }

    @app.post("/api/integrity/baseline/save", tags=["FIM"])
    def api_baseline_save(payload: BaselineSaveRequest, request: Request):
        """Añade una ruta al baseline FIM con su hash SHA-256 y permisos."""
        ruta = payload.ruta
        if not _file_exists(ruta):
            raise HTTPException(
                status_code=404,
                detail=f"La ruta '{ruta}' no existe en el sistema."
            )
        sha256 = _compute_file_sha256(ruta)
        perms = _get_file_permissions_octal(ruta)
        timestamp = __import__("time").time()

        baseline = _load_baseline()
        # Guardar como clave normalizada (path absoluto)
        baseline[ruta] = {
            "ruta": ruta,
            "sha256": sha256,
            "permisiones_octal": perms,
            "timestamp": timestamp,
        }
        _save_baseline(baseline)
        try:
            from app.security_events import log_event
            log_event(
                event_category="file_integrity",
                event_action="fim_baseline_added",
                event_outcome="SUCCESS",
                severity="MEDIUM",
                source_ip=request.client.host if request else "unknown",
                message=f"Ruta '{ruta}' añadida al baseline FIM.",
                request=request,
            )
        except Exception:
            pass
        return {
            "status": "success",
            "mensaje": f"Ruta '{ruta}' añadida al baseline FIM.",
            "sha256": sha256,
            "permisiones_octal": perms,
            "timestamp": timestamp,
        }

    @app.post("/api/integrity/baseline/delete", tags=["FIM"])
    def api_baseline_delete(payload: BaselineDeleteRequest, request: Request):
        """Elimina una ruta del baseline FIM."""
        ruta = payload.ruta
        baseline = _load_baseline()
        if ruta in baseline:
            del baseline[ruta]
            _save_baseline(baseline)
            try:
                from app.security_events import log_event
                log_event(
                    event_category="file_integrity",
                    event_action="fim_baseline_removed",
                    event_outcome="SUCCESS",
                    severity="MEDIUM",
                    source_ip=request.client.host if request else "unknown",
                    message=f"Ruta '{ruta}' eliminada del baseline FIM.",
                    request=request,
                )
            except Exception:
                pass
            return {
                "status": "success",
                "mensaje": f"Ruta '{ruta}' eliminada del baseline FIM.",
            }
        raise HTTPException(
            status_code=404,
            detail=f"Ruta '{ruta}' no encontrada en el baseline FIM."
        )

    @app.get("/api/integrity/baseline/list", tags=["FIM"])
    def api_baseline_list():
        """Lista todas las rutas vigiladas en el baseline."""
        baseline = _load_baseline()
        rutas = list(baseline.keys()) if baseline else []
        return {
            "status": "success",
            "rutas": rutas,
            "count": len(rutas),
        }

    @app.post("/api/integrity/audit", tags=["FIM"], response_model=FIMAuditResult)
    def api_fim_audit(payload: BaselineSaveRequest, request: Request):
        """Ejecuta auditoría FIM: detecta OK, MODIFIED, PERMISSIONS_CHANGED, MISSING."""
        ruta = payload.ruta
        baseline = _load_baseline()

        # Verificar si la ruta estaba en el baseline
        was_present = ruta in baseline
        old_sha = None
        old_perms = None

        if not _file_exists(ruta):
            # Archivo/directorio fue borrado
            if was_present:
                old_sha = baseline[ruta].get("sha256", "")
                old_perms = baseline[ruta].get("permisiones_octal", "")
                # Eliminar del baseline
                del baseline[ruta]
                _save_baseline(baseline)
                # Loguear evento FIM en security_events.jsonl
                try:
                    log_fim_change(request, ruta, "MISSING", old_sha, None)
                except Exception:
                    pass
            return FIMAuditResult(
                estado="MISSING",
                ruta=ruta,
                sha256_anterior=old_sha,
                sha256_nuevo=None,
                permisiones_anteriores=old_perms,
                permisiones_nuevas=None,
                mensaje=f"❌ ARCHIVO BORRADO: La ruta '{ruta}' ya no existe en el sistema.",
            )

        # Calcular hash y permisos actuales
        current_sha256 = _compute_file_sha256(ruta)
        current_perms = _get_file_permissions_octal(ruta)

        if was_present:
            old_sha = baseline[ruta].get("sha256", "")
            old_perms = baseline[ruta].get("permisiones_octal", "")

            # Comparar hash
            if current_sha256 == old_sha:
                # Hash coincide - verificar permisos
                if current_perms == old_perms:
                    # Todo OK
                    return FIMAuditResult(
                        estado="OK",
                        ruta=ruta,
                        sha256_anterior=old_sha,
                        sha256_nuevo=current_sha256,
                        permisiones_anteriores=old_perms,
                        permisiones_nuevas=current_perms,
                        mensaje=f"✅ OK: El archivo '{ruta}' es íntegro (hash y permisos intactos).",
                    )
                else:
                    # Permisos cambiados
                    # Actualizar baseline con nuevos permisos
                    baseline[ruta]["permisiones_octal"] = current_perms
                    baseline[ruta]["timestamp"] = __import__("time").time()
                    _save_baseline(baseline)
                    # Loguear evento FIM en security_events.jsonl
                    try:
                        log_fim_change(request, ruta, "PERMISSIONS_CHANGED", old_perms, current_perms)
                    except Exception:
                        pass
                    return FIMAuditResult(
                        estado="PERMISSIONS_CHANGED",
                        ruta=ruta,
                        sha256_anterior=old_sha,
                        sha256_nuevo=current_sha256,
                        permisiones_anteriores=old_perms,
                        permisiones_nuevas=current_perms,
                        mensaje=f"⚠️ PERMISSIONS_CHANGED: Los permisos del archivo '{ruta}' fueron modificados.",
                    )
            else:
                # Hash modificado (contenido alterado)
                # Actualizar baseline con nuevo hash
                baseline[ruta]["sha256"] = current_sha256
                baseline[ruta]["timestamp"] = __import__("time").time()
                _save_baseline(baseline)
                # Loguear evento FIM en security_events.jsonl
                try:
                    log_fim_change(request, ruta, "MODIFIED", old_sha, current_sha256)
                except Exception:
                    pass
                return FIMAuditResult(
                    estado="MODIFIED",
                    ruta=ruta,
                    sha256_anterior=old_sha,
                    sha256_nuevo=current_sha256,
                    permisiones_anteriores=old_perms,
                    permisiones_nuevas=current_perms,
                    mensaje=f"🔴 MODIFIED: El contenido del archivo '{ruta}' fue alterado (hash cambiado).",
                )
        else:
            # Archivo nuevo que no estaba en baseline - calcular hash inicial
            baseline[ruta] = {
                "ruta": ruta,
                "sha256": current_sha256,
                "permisiones_octal": current_perms,
                "timestamp": __import__("time").time(),
            }
            _save_baseline(baseline)
            return FIMAuditResult(
                estado="OK",
                ruta=ruta,
                sha256_anterior="",
                sha256_nuevo=current_sha256,
                permisiones_anteriores="",
                permisiones_nuevas=current_perms,
                mensaje=f"✅ OK: Archivo '{ruta}' añadido por primera vez al baseline FIM.",
            )