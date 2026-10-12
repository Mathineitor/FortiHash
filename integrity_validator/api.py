"""
Endpoints FastAPI para el Validador de Integridad.
"""

import base64
import logging
from fastapi import Request, HTTPException
from pydantic import BaseModel, Field

from .validator import validate_file
from .algorithms import normalize_hash

logger = logging.getLogger("fortihash.integrity")


class ValidateRequest(BaseModel):
    """Request para validar archivo (modo fallback)."""
    file_bytes_b64: str = Field(..., description="Archivo en base64")
    expected_hash: str = Field(..., min_length=8, description="Hash esperado")


class CompareRequest(BaseModel):
    """Request liviano: solo compara dos hashes ya calculados."""
    computed_hash: str = Field(..., min_length=8)
    expected_hash: str = Field(..., min_length=8)
    algorithm: str = Field(default="sha256")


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