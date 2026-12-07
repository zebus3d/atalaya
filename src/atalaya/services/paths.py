"""Rutas de la aplicación y heurísticas sobre rutas del sistema."""

from __future__ import annotations

import os
from pathlib import Path

APP = "atalaya"


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / APP


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / APP


# Directorios donde cualquiera (o el propio usuario) puede escribir y desde los que
# un binario legítimo casi nunca se ejecuta. Es la ubicación favorita del malware
# que llega por un script descargado.
WRITABLE_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/mqueue/")


def is_writable_exec_location(path: str) -> bool:
    """True si el ejecutable vive en un sitio temporal o escribible por todos."""
    return path.startswith(WRITABLE_EXEC_DIRS)


def is_hidden_path(path: str) -> bool:
    """True si algún componente de la ruta empieza por punto (~/.algo/bin/x).

    Muchos programas legítimos viven en ~/.local o ~/.cache, así que esto solo es
    una pista de gravedad baja, nunca una acusación.
    """
    parts = Path(path).parts
    return any(p.startswith(".") and p not in (".", "..") for p in parts[:-1])


def is_under_home(path: str) -> bool:
    return path.startswith(str(Path.home()) + os.sep) or path.startswith("/home/")
