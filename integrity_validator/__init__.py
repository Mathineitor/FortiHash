"""
FortiHash Integrity Validator
==============================
Valida la integridad de archivos comparando hashes.

Uso:
    from integrity_validator import validate_file, detect_algorithm

    result = validate_file(file_bytes, "abc123...hash esperado...")
    print(result.is_valid, result.algorithm, result.computed_hash)
"""

from .hash_engine import compute_hash, SUPPORTED_ALGORITHMS
from .algorithms import detect_algorithm, normalize_hash, AlgorithmInfo
from .validator import validate_file, ValidationResult

__version__ = "1.0.0"
__all__ = [
    "compute_hash",
    "SUPPORTED_ALGORITHMS",
    "detect_algorithm",
    "normalize_hash",
    "AlgorithmInfo",
    "validate_file",
    "ValidationResult",
]