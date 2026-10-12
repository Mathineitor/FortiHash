"""
Test standalone del validador de integridad.

Uso:
    python -m integrity_validator.test_validator
"""

from integrity_validator import (
    validate_file,
    detect_algorithm,
    normalize_hash,
    compute_hash,
)

print("=" * 70)
print("  FORTIHASH INTEGRITY VALIDATOR - Test Standalone")
print("=" * 70)

# Test 1: Detección
print("\n[Test] Detección de algoritmo:")

tests = [
    ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
    (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha256",
    ),
]

for hash_str, expected in tests:
    info = detect_algorithm(hash_str)
    status = "OK" if info.name == expected else "FAIL"
    print(
        f"   [{status}] {len(hash_str)} chars -> "
        f"{info.name} (esperado: {expected})"
    )

# Test 2: Hash de string vacío
print("\n[Test] Hash de string vacío:")

for algo in ["md5", "sha1", "sha256", "sha512"]:
    print(f"   {algo:<8} = {compute_hash(b'', algo)}")

# Test 3: Validación exitosa
print("\n[Test] Validación exitosa:")

data = b"FortiHash integrity test payload"
sha256_expected = compute_hash(data, "sha256")

result = validate_file(data, sha256_expected)

print(f"   is_valid: {result.is_valid}")
print(f"   Algoritmo: {result.algorithm}")
print(f"   Tamaño: {result.file_size_human}")
print(f"   Mensaje: {result.message}")

# Test 4: Validación fallida
print("\n[Test] Validación fallida:")

manipulated = data + b" "
result_fail = validate_file(manipulated, sha256_expected)

print(f"   is_valid: {result_fail.is_valid}")
print(f"   Mensaje: {result_fail.message}")

# Test 5: Validación con MD5
print("\n[Test] Validación con MD5:")

md5_expected = compute_hash(data, "md5")
result_md5 = validate_file(data, md5_expected)

print(f"   is_valid: {result_md5.is_valid}")
print(f"   Seguridad: {result_md5.security_level}")

# Test 6: Hash malformado
print("\n[Test] Hash malformado:")

try:
    validate_file(data, "abc123")
except ValueError as e:
    print(f"   OK - Error capturado: {e}")

# Test 7: Normalización
print("\n[Test] Normalización:")

for s in ["  ABC123  ", "sha256:abc123", "ABC\n123"]:
    print(f"   {s!r:25} -> {normalize_hash(s)!r}")

print("\n" + "=" * 70)
print("  Tests completados")
print("=" * 70)