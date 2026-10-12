"""
Motor de cálculo de hashes usando hashlib.
"""

import hashlib
from typing import Dict


SUPPORTED_ALGORITHMS: Dict[str, callable] = {
    "md5":    hashlib.md5,
    "sha1":   hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}


def compute_hash(data: bytes, algorithm: str) -> str:
    "calcula hash de bytes que ya tienes en memoria."
    
    algo = algorithm.lower()
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Algoritmo '{algorithm}' no soportado. "
            f"Usa uno de: {', '.join(SUPPORTED_ALGORITHMS.keys())}"
        )

    hasher = SUPPORTED_ALGORITHMS[algo]()
    hasher.update(data)
    return hasher.hexdigest()


def compute_hash_streaming(file_path: str, algorithm: str, chunk_size: int = 65536) -> str:
    """calcula hash leyendo el archivo en disco por chunks de 64KB (útil para archivos muy grandes sin saturar la RAM)"""
    algo = algorithm.lower()
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Algoritmo '{algorithm}' no soportado.")

    hasher = SUPPORTED_ALGORITHMS[algo]()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()