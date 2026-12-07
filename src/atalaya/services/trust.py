"""Qué se considera «legítimo conocido» y la lista blanca del usuario.

Dos niveles, para poder ocultar el ruido sin esconder nada peligroso:

1. **Verificado por paquete**: el ejecutable (y el fichero que lo arranca) los instaló
   el gestor de paquetes de la distribución y no hay ningún aviso de gravedad media o
   alta. Es el equivalente Linux de «firmado por Microsoft» en Autoruns.
2. **De confianza (usuario)**: lo que el usuario marca a mano. Se guarda en
   ~/.config/atalaya/trusted.json. Si un elemento de confianza cambia de orden o de
   ejecutable, deja de coincidir y vuelve a mostrarse.

Un aviso ALTO nunca se oculta, aunque el usuario lo haya marcado como de confianza.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from . import pkgowner
from .findings import Flag, Severity
from .paths import config_dir

_lock = threading.Lock()
_trusted: set[str] | None = None


def _file() -> Path:
    return config_dir() / "trusted.json"


def _load() -> set[str]:
    global _trusted
    if _trusted is None:
        try:
            data = json.loads(_file().read_text())
            _trusted = {str(x) for x in data.get("trusted", [])}
        except (OSError, ValueError, AttributeError):
            _trusted = set()
    return _trusted


def _save() -> None:
    path = _file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"trusted": sorted(_load())}, indent=2, ensure_ascii=False))
    os.replace(tmp, path)


def is_trusted(key: str) -> bool:
    with _lock:
        return key in _load()


def set_trusted(key: str, trusted: bool) -> None:
    with _lock:
        keys = _load()
        if trusted:
            keys.add(key)
        else:
            keys.discard(key)
        _save()


def trusted_count() -> int:
    with _lock:
        return len(_load())


def clear() -> None:
    with _lock:
        _load().clear()
        _save()


def packaged_and_clean(paths: list[str], flags: list[Flag]) -> bool:
    """True si todas las rutas (las vacías no cuentan) son de un paquete y no hay
    avisos de gravedad media o alta."""
    if any(f.severity >= Severity.MEDIUM for f in flags):
        return False
    real = [p for p in paths if p]
    return bool(real) and all(pkgowner.is_packaged(p) is True for p in real)


def hideable(verified: bool, key: str, flags: list[Flag]) -> bool:
    """¿Se puede ocultar con «Ocultar lo legítimo conocido»?"""
    if any(f.severity >= Severity.HIGH for f in flags):
        return False
    return verified or is_trusted(key)
