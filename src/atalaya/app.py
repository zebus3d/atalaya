"""Arranque de la aplicación."""

from __future__ import annotations

import argparse
import sys
import traceback

from . import __version__
from .log import log, setup


def _excepthook(exc_type, exc, tb) -> None:
    """PySide6 se traga las excepciones de los slots: al log y un aviso visible."""
    text = "".join(traceback.format_exception(exc_type, exc, tb))
    log.error("error no controlado:\n%s", text)
    sys.__stderr__.write(text)
    try:
        from PySide6.QtWidgets import QApplication, QMessageBox
        if QApplication.instance() and not getattr(_excepthook, "showing", False):
            _excepthook.showing = True
            QMessageBox.critical(None, "Atalaya",
                                 f"Ha ocurrido un error inesperado:\n\n{exc}\n\n"
                                 "Los detalles están en ~/.local/state/atalaya/atalaya.log")
            _excepthook.showing = False
    except Exception:  # noqa: BLE001 - el hook nunca debe fallar
        pass


def _icon():
    """El icono del tema si está instalado (install.sh); si no, el SVG del repo."""
    from pathlib import Path

    from PySide6.QtGui import QIcon
    icon = QIcon.fromTheme("atalaya")
    if icon.isNull():
        svg = Path(__file__).resolve().parents[2] / "data" / "atalaya.svg"
        icon = QIcon(str(svg))
    return icon


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="atalaya", description="Auditoría de seguridad para Linux")
    parser.add_argument("--version", action="version", version=f"Atalaya {__version__}")
    parser.add_argument("--screenshot", metavar="PNG",
                        help="abre la ventana, guarda una captura y sale (para pruebas)")
    parser.add_argument("--page", default="summary", help="página inicial (con --screenshot)")
    args = parser.parse_args(argv)

    setup()
    sys.excepthook = _excepthook
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from .ui import theme
    from .ui.main_window import MainWindow

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Atalaya")
    app.setDesktopFileName("atalaya")
    # Sin setStyle: Qt usa el estilo y la paleta del escritorio (Breeze en Plasma, con el
    # esquema de color y el acento del usuario). En otros escritorios, el suyo o Fusion.
    app.setWindowIcon(_icon())
    theme.init(app)
    app.setStyleSheet(theme.build_qss())
    win = MainWindow()
    win.show()
    log.info("Atalaya %s arrancada", __version__)
    if args.screenshot:
        win.go(args.page)
        QTimer.singleShot(3500, lambda: (win.grab().save(args.screenshot), app.quit()))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
