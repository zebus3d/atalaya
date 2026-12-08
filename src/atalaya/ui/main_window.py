"""Ventana principal: barra lateral + páginas."""

from __future__ import annotations

import os

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon, QPalette
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
                               QMainWindow, QMessageBox, QPushButton, QStackedWidget, QToolButton,
                               QVBoxLayout, QWidget)

from ..services import privileged
from . import common, theme
from .audit_page import AuditPage
from .autoruns_page import AutorunsPage
from .file_page import FilePage
from .network_page import NetworkPage
from .processes_page import ProcessesPage
from .settings_dialog import SettingsDialog
from .summary_page import SummaryPage
from .vulns_page import VulnsPage

# (clave, texto, ayuda, iconos del tema de iconos del escritorio, del preferido al de reserva)
NAV = [
    ("summary", "Resumen", "Análisis rápido de todo el equipo, con un veredicto en una frase.",
     ("security-high", "security-medium")),
    ("processes", "Procesos", "Lo que se está ejecutando ahora (como Process Explorer o htop).",
     ("utilities-system-monitor", "system-run")),
    ("network", "Red", "Conexiones abiertas y puertos (como TCPView o netstat).",
     ("network-wired", "network-workgroup")),
    ("autoruns", "Autoarranque", "Todo lo que se pone en marcha solo (como Autoruns).",
     ("preferences-system-startup", "system-run")),
    ("audit", "Auditoría", "Comprobaciones de la configuración de seguridad.",
     ("view-task", "checkmark", "dialog-ok")),
    ("vulns", "Vulnerabilidades", "Paquetes instalados con fallos de seguridad publicados (como arch-audit).",
     ("tools-report-bug", "security-medium", "dialog-warning")),
    ("file", "Analizar binario",
     "Huella y VirusTotal, cadenas de texto (strings), ensamblador y pseudocódigo C de un fichero.",
     ("document-preview", "system-search")),
]


def theme_icon(*names: str) -> QIcon:
    for name in names:
        icon = QIcon.fromTheme(name)
        if not icon.isNull():
            return icon
    return QIcon()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Atalaya — auditoría de seguridad")
        self.resize(1280, 820)
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        side = QWidget()
        side.setFixedWidth(220)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(8, 12, 8, 8)
        sl.setSpacing(6)
        title = QLabel("Atalaya")
        title.setObjectName("AppTitle")
        sl.addWidget(title)

        self.stack = QStackedWidget()
        self.summary_page = SummaryPage(self)
        self.processes_page = ProcessesPage(self)
        self.network_page = NetworkPage(self)
        self.autoruns_page = AutorunsPage(self)
        self.audit_page = AuditPage(self)
        self.vulns_page = VulnsPage(self)
        self.file_page = FilePage(self)
        self.pages = {
            "summary": self.summary_page, "processes": self.processes_page,
            "network": self.network_page, "autoruns": self.autoruns_page,
            "audit": self.audit_page, "vulns": self.vulns_page, "file": self.file_page,
        }
        self.summary_page.navigate.connect(self.go)

        # Lista nativa (como el panel de Dolphin o Preferencias del sistema): la dibuja el
        # estilo del escritorio, con su resaltado y su acento, y se maneja con el teclado.
        self.nav = QListWidget()
        self.nav.setFrameShape(QFrame.NoFrame)
        self.nav.setIconSize(QSize(22, 22))
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        pal = self.nav.palette()
        pal.setColor(QPalette.Base, pal.color(QPalette.Window))
        self.nav.setPalette(pal)
        self.nav_keys: list[str] = []
        for key, label, tip, icons in NAV:
            item = QListWidgetItem(theme_icon(*icons), label)
            item.setToolTip(tip)
            item.setSizeHint(QSize(0, 38))
            self.nav.addItem(item)
            self.nav_keys.append(key)
            self.stack.addWidget(self.pages[key])
        self.nav.currentRowChanged.connect(
            lambda row: row >= 0 and self.stack.setCurrentWidget(self.pages[self.nav_keys[row]]))
        sl.addWidget(self.nav, 1)
        self.admin_label = QLabel("● Modo administrador")
        self.admin_label.setToolTip("Atalaya puede ver todo el sistema (solo lectura).\n"
                                    "Se desactiva al cerrar Atalaya.")
        self.admin_label.setVisible(os.geteuid() == 0)
        sl.addWidget(self.admin_label)
        settings = QToolButton()
        settings.setText("Ajustes")
        settings.setIcon(theme_icon("configure", "preferences-system"))
        settings.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        settings.setAutoRaise(True)
        settings.setToolTip("Clave de VirusTotal y lista de confianza.")
        settings.clicked.connect(self.open_settings)
        sl.addWidget(settings)
        self.restyle()

        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(0)
        self.banner_wrap = None
        if os.geteuid() != 0:
            ban = common.banner(
                "Estás usando Atalaya sin permisos de administrador: no puede ver los procesos de "
                "otros usuarios ni algunos ficheros del sistema. Desbloquéalo para revisarlo todo.")
            self.unlock_btn = QPushButton("Desbloquear con contraseña de administrador")
            self.unlock_btn.setObjectName("Primary")
            self.unlock_btn.setToolTip(
                "Pide tu contraseña una vez y arranca un ayudante de SOLO LECTURA con permisos de\n"
                "administrador. La ventana sigue funcionando con tu usuario.")
            self.unlock_btn.clicked.connect(self.unlock)
            ban.layout().addWidget(self.unlock_btn)
            ban.layout().setStretch(0, 1)
            wrap = QWidget()
            wl = QVBoxLayout(wrap)
            wl.setContentsMargins(16, 10, 16, 0)
            wl.addWidget(ban)
            bl.addWidget(wrap)
            self.banner_wrap = wrap
        bl.addWidget(self.stack, 1)

        line = QFrame()
        line.setFrameShape(QFrame.VLine)
        line.setFrameShadow(QFrame.Sunken)
        root.addWidget(side)
        root.addWidget(line)
        root.addWidget(body, 1)
        self.setCentralWidget(central)
        self.go("summary")

    def unlock(self) -> None:
        res = QMessageBox.question(
            self, "Modo administrador",
            "Atalaya va a pedirte la contraseña de administrador para poder ver todo el sistema: "
            "los procesos y conexiones de root, cron, sudoers, /root…\n\n"
            "• Solo LEE: no cambia ni borra nada.\n"
            "• La ventana sigue funcionando con tu usuario; los permisos los tiene un pequeño "
            "ayudante que se cierra al salir de Atalaya.\n"
            "• La primera vez se instala en /usr/local/libexec/atalaya/.\n\n¿Continuar?")
        if res != QMessageBox.Yes:
            return
        self.unlock_btn.setEnabled(False)
        self.unlock_btn.setText("Esperando la contraseña…")
        from .workers import run_task
        run_task(lambda _p: privileged.start(), self._unlocked, self._unlock_failed)

    def _unlocked(self, _res) -> None:
        if self.banner_wrap is not None:
            self.banner_wrap.setVisible(False)
        self.admin_label.setVisible(True)
        # Releer lo que se ve con más permisos.
        for page in (self.processes_page, self.network_page, self.autoruns_page):
            page.loaded_once = False
            if page.isVisible():
                page.refresh()

    def _unlock_failed(self, msg: str) -> None:
        self.unlock_btn.setEnabled(True)
        self.unlock_btn.setText("Desbloquear con contraseña de administrador")
        QMessageBox.warning(self, "Modo administrador", msg.split(": ", 1)[-1])

    def closeEvent(self, event) -> None:
        privileged.stop()
        super().closeEvent(event)

    def go(self, key: str) -> None:
        self.stack.setCurrentWidget(self.pages[key])
        self.nav.setCurrentRow(self.nav_keys.index(key))

    def restyle(self) -> None:
        """Colores propios que dependen del tema (al arrancar y si el usuario lo cambia)."""
        from ..services.findings import Severity
        self.admin_label.setStyleSheet(
            f"color: {theme.SEVERITY_COLOR[Severity.INFO]}; padding: 4px 8px;")
        self.summary_page.restyle()

    def changeEvent(self, event) -> None:
        from PySide6.QtCore import QEvent
        if event.type() == QEvent.PaletteChange and hasattr(self, "admin_label"):
            from PySide6.QtWidgets import QApplication
            app = QApplication.instance()
            theme.init(app)
            app.setStyleSheet(theme.build_qss())
            self.restyle()
        super().changeEvent(event)

    def analyze_file(self, path: str) -> None:
        self.go("file")
        self.file_page.load(path)

    def show_process(self, pid: int) -> None:
        self.go("processes")
        page = self.processes_page
        page.hide_legit.setChecked(False)
        page.restore_selection(pid)

    def open_settings(self) -> None:
        SettingsDialog(self).exec()
