#!/bin/sh
# Lanza Atalaya en desarrollo. Si falta el entorno, lo crea.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ ! -x "$HERE/.venv/bin/python" ]; then
    echo "Creando entorno virtual (.venv)..."
    python3 -m venv --system-site-packages "$HERE/.venv"
    "$HERE/.venv/bin/pip" install -q -r "$HERE/requirements.txt"
fi
export PYTHONPATH="$HERE/src${PYTHONPATH:+:$PYTHONPATH}"
exec "$HERE/.venv/bin/python" -m atalaya "$@"
