# 🛡️ FortiHash v2.0 - Security Operations Center (SOC) Documentation

FortiHash es una bóveda de contraseñas de alta seguridad con arquitectura **Zero-Knowledge**, diseñada para entornos que requieren auditoría constante y detección activa de amenazas (**Mini-EDR**).

## 🚀 Arquitectura de Seguridad (Mermaid)

```mermaid
graph TD
    A[Usuario/Navegador] -- HTTPS/HttpOnly --> B[FastAPI Backend]
    B -- Middleware --> C{Capas de Seguridad}
    C -- 1 --> D[Localhost Pinning]
    C -- 2 --> E[CSRF/Security Headers]
    C -- 3 --> F[Zero-Knowledge Session]
    B -- Mini-EDR --> G[Scan /proc/pid]
    G -- Detect --> H[MITRE ATT&CK Mapping]
    B -- FIM --> I[File Integrity Monitor]
    B -- Logs --> J[ECS/JSONL SIEM Telemetry]
    B -- Crypto --> K[AES-256-GCM v2 FH02]
```

## 🔒 Threat Model (Resumen)

| Amenaza | Mitigación FortiHash | Severidad |
| :--- | :--- | :--- |
| **Fuerza Bruta** | Bloqueo exponencial (Lockout) de 30s-120s tras fallos consecutivos. | Alta |
| **Exfiltración de RAM** | Zeroización de `bytearray` del material criptográfico tras cierre de sesión. | Crítica |
| **Tampering de Bóveda** | Integridad AES-256-GCM con Magic Bytes `FH02`. Fallo total en descifrado si se altera 1 bit. | Crítica |
| **Reverse Shells** | Mini-EDR con escaneo de `/proc` y detección de patrones `bash -i`, `nc -e`. | Alta |
| **Inyección de Código** | Middleware de Seguridad con CSP estricto y X-Frame-Options DENY. | Media |

## 📊 Telemetría SIEM (ECS/JSONL)

Todos los eventos de seguridad se registran en `logs/security_events.jsonl` bajo el estándar **Elastic Common Schema (ECS)**.

**Ejemplo de evento (FIM):**
```json
{
  "@timestamp": "2026-12-16T10:00:00Z",
  "event": { "category": "file", "type": "change", "outcome": "success" },
  "file": { "path": "/path/to/vault.enc", "hash": "sha256:..." },
  "message": "FIM detection: MODIFIED"
}
```

## 🚨 Incident Response Playbook (Detección de Mini-EDR)

En caso de alerta por **Reverse Shell (T1059.001)**:
1. **Contención:** El sistema registra el PID y el usuario. El analista debe ejecutar `kill -9 <PID>`.
2. **Erradicación:** Identificar el binario en la ruta detectada (ej. `/tmp/payload`) y eliminarlo.
3. **Recuperación:** Validar la integridad de los archivos del sistema usando el endpoint `/api/integrity/audit`.
4. **Lecciones Aprendidas:** Revisar el log de telemetría para trazar el `Origin` de la conexión sospechosa.

## 🛠️ Verificación de Seguridad

Para ejecutar la suite completa de pruebas de seguridad:
```bash
pytest tests/test_phase3.py -v
```

Para auditoría de código estática:
```bash
bandit -r . -ll
pip-audit
```

---
**Desarrollado por:** Thiago Calderon
**Versión:** 2.0.0 (Fase 3 Completa)
