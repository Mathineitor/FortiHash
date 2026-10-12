"""
Detección automática del algoritmo hash por longitud del string.
"""

from dataclasses import dataclass


@dataclass
class AlgorithmInfo:
    name: str
    digest_size: int
    hex_length: int
    web_crypto_supported: bool
    security_level: str  # 'secure' | 'weak' | 'broken'


_ALGORITHM_TABLE = {
    32:  AlgorithmInfo("md5",     16,  32,  False, "broken"),
    40:  AlgorithmInfo("sha1",    20,  40,  True,  "weak"),
    64:  AlgorithmInfo("sha256",  32,  64,  True,  "secure"),
    96:  AlgorithmInfo("sha384",  48,  96,  True,  "secure"),
    128: AlgorithmInfo("sha512",  64,  128, True,  "secure"),
}


def detect_algorithm(hash_string: str) -> AlgorithmInfo:
    if not hash_string:
        raise ValueError("Hash vacío.")

    clean = hash_string.strip().lower()
    if ":" in clean:
        clean = clean.split(":", 1)[1]

    hex_length = len(clean)

    if hex_length not in _ALGORITHM_TABLE:
        raise ValueError(
            f"Longitud de hash no reconocida ({hex_length} caracteres). "
            f"Esperado: 32 (MD5), 40 (SHA-1), 64 (SHA-256), 96 (SHA-384) o 128 (SHA-512)."
        )

    try:
        int(clean, 16)
    except ValueError:
        raise ValueError("El hash contiene caracteres no hexadecimales.")

    return _ALGORITHM_TABLE[hex_length]


def normalize_hash(hash_string: str) -> str:
    clean = hash_string.strip().lower().replace(" ", "").replace("\n", "")
    if ":" in clean:
        clean = clean.split(":", 1)[1]
    return clean


def is_valid_hex(hash_string: str, expected_length: int) -> bool:
    clean = normalize_hash(hash_string)
    if len(clean) != expected_length:
        return False
    try:
        int(clean, 16)
        return True
    except ValueError:
        return False