"""Biometric Auth — módulo independiente de FortiHash.

Añade autenticación biométrica facial (ArcFace) + MFA con contraseña maestra.
- Reutiliza app.FortiHash.derive_key (PBKDF2)
- Reutiliza integrity_validator.hash_engine.compute_hash (SHA-256)
- Reutiliza app.main.FAILED_ATTEMPTS (lockout)
- Reutiliza logger "FortiHashAudit"
"""

"""Biometric Auth — módulo independiente de FortiHash.

Añade autenticación biométrica facial (ArcFace) + MFA con contraseña maestra.
- Reutiliza app.FortiHash.derive_key (PBKDF2)
- Reutiliza integrity_validator.hash_engine.compute_hash (SHA-256)
- Reutiliza app.main.FAILED_ATTEMPTS (lockout)
- Reutiliza logger "FortiHashAudit"
"""
__version__ = "1.0.0"
