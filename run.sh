#!/bin/bash
echo "🔒 Iniciando entorno de FortiHash..."

# Activa el entorno virtual
source venv/bin/activate

# Instala dependencias silenciosamente si falta alguna
pip install -r requirements.txt -q

# Abre el navegador de forma universal usando Python
python -m webbrowser "http://127.0.0.1:8000" &

# Levanta el servidor
echo "🚀 Servidor en línea. Presiona CTRL+C para salir."
uvicorn app.main:app --reload
