"""Ventana principal: barra lateral + páginas."""

from __future__ import annotations

import os

from PySide6.QtWidgets import (QButtonGroup, QFrame, QHBoxLayout, QLabel, QMainWindow,
                               QPushButton, QStackedWidget, QVBoxLayout, QWidget)

from . import common
from .audit_page import AuditPage
from .autoruns_page import AutorunsPage
from .file_page import FilePage
from .network_page import NetworkPage
from .processes_page import ProcessesPage
from .settings_dialog import SettingsDialog
from .summary_page import SummaryPage

NAV = [
    ("summary", "Resumen", "Análisis rápido de todo el equipo, con un veredicto en una frase."),
    ("processes", "Procesos", "Lo que se está ejecutando ahora (como Process Explorer o htop)."),
    ("network", "Red", "Conexiones abiertas y puertos (como TCPView o netstat)."),
    ("autoruns", "Autoarranque", "Todo lo que se pone en marcha solo (como Autoruns)."),
    ("audit", "Auditoría", "Comprobaciones de la configuración de seguridad."),
    ("file", "Analizar fichero", "Huella, VirusTotal y cadenas de texto de un fichero."),
]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Atalaya — auditoría de seguridad")
        self.resize(1280, 820)
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(210)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(10, 14, 10, 14)
        title = QLabel("Atalaya")
        title.setObjectName("AppTitle")
        sl.addWidget(title)

        self.stack = QStackedWidget()
        self.summary_page = SummaryPage(self)
        self.processes_page = ProcessesPage(self)
        self.network_page = NetworkPage(self)
        self.autoruns_page = AutorunsPage(self)
        self.audit_page = AuditPage(self)
        self.file_page = FilePage(self)
        self.pages = {
            "summary": self.summary_page, "processes": self.processes_page,
            "network": self.network_page, "autoruns": self.autoruns_page,
            "audit": self.audit_page, "file": self.file_page,
        }
        self.summary_page.navigate.connect(self.go)

        self.nav = QButtonGroup(self)
        self.nav.setExclusive(True)
        self.nav_buttons: dict[str, QPushButton] = {}
        for key, label, tip in NAV:
            b = QPushButton(label)
            b.setObjectName("NavButton")
            b.setCheckable(True)
            b.setToolTip(tip)
            b.clicked.connect(lambda _c=False, k=key: self.go(k))
            self.nav.addButton(b)
            self.nav_buttons[key] = b
            sl.addWidget(b)
            self.stack.addWidget(self.pages[key])
        sl.addStretch(1)
        settings = QPushButton("Ajustes")
        settings.setObjectName("NavButton")
        settings.setToolTip("Clave de VirusTotal y lista de confianza.")
        settings.clicked.connect(self.open_settings)
        sl.addWidget(settings)

        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(0)
        if os.geteuid() != 0:
            ban = common.banner(
                "Estás usando Atalaya sin permisos de administrador. Funciona, pero no puede ver "
                "los detalles de los procesos de otros usuarios ni algunos ficheros del sistema. "
                "Lo que no ha podido revisar te lo dice en cada sección.")
            ban.setContentsMargins(16, 10, 16, 0)
            wrap = QWidget()
            wl = QVBoxLayout(wrap)
            wl.setContentsMargins(16, 10, 16, 0)
            wl.addWidget(ban)
            bl.addWidget(wrap)
        bl.addWidget(self.stack, 1)

        root.addWidget(side)
        root.addWidget(body, 1)
        self.setCentralWidget(central)
        self.go("summary")

    def go(self, key: str) -> None:
        self.stack.setCurrentWidget(self.pages[key])
        self.nav_buttons[key].setChecked(True)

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
