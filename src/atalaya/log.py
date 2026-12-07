"""Log de la aplicación en ~/.local/state/atalaya/atalaya.log."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from .services.paths import state_dir

log = logging.getLogger("atalaya")


def setup() -> None:
    if log.handlers:
        return
    log.setLevel(logging.INFO)
    try:
        d = state_dir()
        d.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(d / "atalaya.log", maxBytes=1_000_000,
                                                       backupCount=2, encoding="utf-8")
    except OSError:
        handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
