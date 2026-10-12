"""
Lógica principal del validador de integridad.
"""

import time
from dataclasses import dataclass, asdict
from typing import List

from .hash_engine import compute_hash
from .algorithms import detect_algorithm, normalize_hash


@dataclass
class ValidationResult:
    is_valid: bool
    algorithm: str
    expected_hash: str
    computed_hash: str
    file_size_bytes: int
    file_size_human: str
    duration_ms: float
    security_level: str
    message: str
    recommendations: List[str]

    def to_dict(self) -> dict:
        return asdict(self)


def _format_size(num_bytes: int) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num_bytes < 1024.0:
            return f"{num_bytes:.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} PB"


def _build_recommendations(is_valid: bool, security_level: str, algorithm: str) -> List[str]:
    recs = []

    if not is_valid:
        recs.append(
            "El archivo NO coincide con el hash esperado. "
            "Posibles causas: descarga corrupta, archivo manipulado, "
            "o versión diferente a la original."
        )
        recs.append(
            "Recomendación: NO ejecutes este archivo. "
            "Vuelve a descargarlo desde la fuente oficial."
        )
    else:
        recs.append("El archivo es íntegro. Puedes usarlo con confianza.")

    if security_level == "broken":
        recs.append(
            "MD5 es un algoritmo roto. Aunque el archivo sea válido, "
            "el proveedor debería ofrecer SHA-256 o superior."
        )
    elif security_level == "weak":
        recs.append(
            "SHA-1 tiene vulnerabilidades conocidas. "
            "Aceptable para verificación casual, no para fines forenses."
        )

    if algorithm == "sha256":
        recs.append("SHA-256 es el estándar recomendado actualmente.")

    return recs


def validate_file(file_bytes: bytes, expected_hash: str) -> ValidationResult:
    """
    Valida la integridad de un archivo contra un hash esperado.

    Args:
        file_bytes: contenido del archivo en bytes.
        expected_hash: hash que el usuario pegó (acepta formato
                       "abc123...", "sha256:abc123...", con espacios).

    Returns:
        ValidationResult con toda la información del análisis.
    """
    start = time.time()

    algo_info = detect_algorithm(expected_hash)
    expected_clean = normalize_hash(expected_hash)

    computed = compute_hash(file_bytes, algo_info.name)

    is_valid = (computed == expected_clean)
    duration_ms = (time.time() - start) * 1000

    if is_valid:
        message = (
            f"INTEGRIDAD VERIFICADA — El archivo coincide exactamente "
            f"con el hash {algo_info.name.upper()} esperado."
        )
    else:
        message = (
            f"ARCHIVO MANIPULADO — El hash calculado ({computed[:16]}...) "
            f"NO coincide con el esperado ({expected_clean[:16]}...)."
        )

    recs = _build_recommendations(is_valid, algo_info.security_level, algo_info.name)

    return ValidationResult(
        is_valid=is_valid,
        algorithm=algo_info.name,
        expected_hash=expected_clean,
        computed_hash=computed,
        file_size_bytes=len(file_bytes),
        file_size_human=_format_size(len(file_bytes)),
        duration_ms=round(duration_ms, 2),
        security_level=algo_info.security_level,
        message=message,
        recommendations=recs,
    )


def quick_check(file_bytes: bytes, expected_hash: str) -> bool:
    """Versión simplificada que solo devuelve True/False."""
    try:
        return validate_file(file_bytes, expected_hash).is_valid
    except Exception:
        return False