#!/bin/bash
# 🛡️ FortiHash v2.0 — Script de arranque (Linux)
# Crea el entorno virtual si falta, instala dependencias y levanta el servidor.
# En Linux sin entorno gráfico, solo imprime la URL (no intenta abrir navegador).

set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

VENV_DIR="venv"
REQUIREMENTS="requirements.txt"
PORT="${PORT:-8000}"
HOST="${HOST:-127.0.0.1}"
URL="http://${HOST}:${PORT}"

echo "🔒 Iniciando entorno de FortiHash..."
echo "📁 Directorio: $APP_DIR"

# --- 1) Entorno virtual -------------------------------------------------------
if [ ! -x "$VENV_DIR/bin/python" ] && [ ! -x "$VENV_DIR/bin/python3" ]; then
    echo "📦 Entorno virtual no encontrado. Creando en $VENV_DIR ..."
    python3 -m venv "$VENV_DIR"
fi

# Activar el entorno virtual
# shellcheck source=/dev/null
source "$VENV_DIR/bin/activate"

# --- 2) Dependencias ----------------------------------------------------------
if [ -f "$REQUIREMENTS" ]; then
    echo "⬇️  Instalando/actualizando dependencias desde $REQUIREMENTS ..."
    pip install --upgrade pip -q
    pip install -r "$REQUIREMENTS" -q
else
    echo "⚠️  No se encontró $REQUIREMENTS; saltando instalación de dependencias."
fi

# --- 3) Comprobar que uvicorn esté disponible --------------------------------
if ! command -v uvicorn >/dev/null 2>&1; then
    echo "❌ uvicorn no está disponible. Instala las dependencias y vuelve a intentar."
    exit 1
fi

# --- 4) Abrir el navegador solo si hay entorno gráfico -----------------------
if command -v python3 >/dev/null 2>&1; then
    HAS_DISPLAY=0
    if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
        HAS_DISPLAY=1
    elif python3 -c "import shutil, sys; sys.exit(0 if shutil.which('xdg-open') else 1)" 2>/dev/null; then
        HAS_DISPLAY=1
    fi

    if [ "$HAS_DISPLAY" -eq 1 ]; then
        echo "🌐 Abriendo navegador en $URL ..."
        (python3 -m webbrowser "$URL" >/dev/null 2>&1 &)
    else
        echo "ℹ️  No se detectó entorno gráfico (sin DISPLAY/WAYLAND_DISPLAY/xdg-open)."
        echo "   Abre manualmente en tu navegador: $URL"
    fi
fi

# --- 5) Levantar el servidor --------------------------------------------------
echo "🚀 Servidor en línea. Presiona CTRL+C para salir."
echo "   URL: $URL"
uvicorn app.main:app --host "$HOST" --port "$PORT" --reload
