# 🔐 FortiHash

Un gestor de contraseñas y sistema de autenticación biométrica que corre 100% en local. Todo el procesamiento y cifrado se hace en tu máquina (localhost). Tus credenciales y datos faciales nunca tocan internet.

## ¿Qué incluye?

* **Bóveda de contraseñas:** Cifrada con AES-256 (Fernet) y claves derivadas por PBKDF2HMAC. Incluye generador de claves y revisa filtraciones en *Have I Been Pwned* usando k-Anonymity (solo manda 5 caracteres del hash).
* **Face ID Local:** Usa InsightFace para reconocimiento facial. Tiene liveness detection (parpadeos, movimiento de cabeza, análisis de textura) para evitar que te engañen con una foto. Los datos biométricos se guardan en una bóveda separada cifrada con AES-256-GCM.
* **Auditoría del sistema:** Escanea puertos en escucha real (leyendo `/proc/net` o usando `psutil`) y alerta sobre procesos sospechosos o ejecutables raros en carpetas temporales.
* **Validador de archivos:** Calcula hashes (MD5, SHA-256, etc.) directo en el navegador para comprobar la integridad de tus descargas.

## Stack técnico

* **Backend:** Python, FastAPI, Uvicorn
* **Criptografía:** Cryptography (Fernet, AES-GCM, HKDF)
* **Biometría & IA:** InsightFace, OpenCV, NumPy
* **Frontend:** Vanilla JS, HTML, Tailwind CSS

## Instalación y uso

1. **Clona el repositorio:**
```bash
git clone https://github.com/TU_USUARIO/FortiHash.git
cd FortiHash
Crea y activa un entorno virtual (muy recomendado para aislar las librerías de IA):

En Linux / macOS:

Bash
python3 -m venv venv
source venv/bin/activate
En Windows:

PowerShell
python -m venv venv
.\venv\Scripts\activate
Instala las dependencias:

Bash
pip install -r requirements.txt
Levanta el servidor:

Bash
./run.sh
(Si usas Windows , linux o mac , prefieres hacerlo a mano, corre: uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload)

Estructura principal
Plaintext
FortiHash/
├── app/
│   ├── FortiHash.py          # Core criptográfico
│   ├── main.py               # API y middlewares (anti-CSRF, Localhost-only)
│   └── static/               # Frontend
├── biometric_auth/           # Lógica de Face ID y bóveda biométrica separada
├── integrity_validator/      # Módulo de validación de hashes
├── port_analyzer/            # Escaneo de red y heurística de procesos
└── run.sh                    # Script de arranque
Nota: Este es un proyecto estrictamente local. Si olvidas tu contraseña maestra, no hay backend en la nube ni correo de recuperación. Tendrás que borrar la bóveda y empezar de cero.
