#!/bin/sh
# Lanza Atalaya. Usa el Python del sistema si ya tiene PySide6 y psutil (p. ej. de
# pacman); si no, crea un .venv la primera vez e instala las dependencias.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
export PYTHONPATH="$HERE/src${PYTHONPATH:+:$PYTHONPATH}"
if python3 -c "import PySide6.QtWidgets, psutil" 2>/dev/null; then
    exec python3 -m atalaya "$@"
fi
if [ ! -x "$HERE/.venv/bin/python" ]; then
    echo "Creando entorno virtual (.venv)..."
    python3 -m venv --system-site-packages "$HERE/.venv"
    "$HERE/.venv/bin/pip" install -q -r "$HERE/requirements.txt"
fi
exec "$HERE/.venv/bin/python" -m atalaya "$@"
