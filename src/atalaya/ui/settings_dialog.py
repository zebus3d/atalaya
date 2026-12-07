"""Ajustes: la clave de VirusTotal y la lista de confianza."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit,
                               QMessageBox, QPushButton, QVBoxLayout)

from ..services import trust, virustotal


class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Ajustes de Atalaya")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)

        title = QLabel("<b>VirusTotal</b>")
        lay.addWidget(title)
        help_ = QLabel(
            "Para consultar ficheros en VirusTotal hace falta una clave gratuita: crea una cuenta "
            "en <a href='https://www.virustotal.com/gui/join-us'>virustotal.com</a>, entra en tu "
            "perfil → «API key» y pégala aquí. Se guarda solo en este equipo "
            "(~/.config/atalaya/virustotal.key, legible solo por ti).")
        help_.setWordWrap(True)
        help_.setOpenExternalLinks(True)
        help_.setTextFormat(Qt.RichText)
        lay.addWidget(help_)
        row = QHBoxLayout()
        self.key = QLineEdit(virustotal.load_key())
        self.key.setEchoMode(QLineEdit.Password)
        self.key.setPlaceholderText("Clave de la API de VirusTotal")
        row.addWidget(self.key, 1)
        show = QPushButton("Mostrar")
        show.setCheckable(True)
        show.toggled.connect(lambda on: self.key.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password))
        row.addWidget(show)
        lay.addLayout(row)

        lay.addSpacing(14)
        lay.addWidget(QLabel("<b>Lista de confianza</b>"))
        self.trust_label = QLabel()
        self.trust_label.setWordWrap(True)
        lay.addWidget(self.trust_label)
        clear = QPushButton("Vaciar la lista de confianza")
        clear.setObjectName("Danger")
        clear.clicked.connect(self._clear_trust)
        lay.addWidget(clear, 0, Qt.AlignLeft)
        self._update_trust()

        lay.addStretch(1)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Save).setText("Guardar")
        buttons.button(QDialogButtonBox.Cancel).setText("Cancelar")
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)

    def _update_trust(self) -> None:
        n = trust.trusted_count()
        self.trust_label.setText(
            f"Has marcado {n} elemento{'s' if n != 1 else ''} como «de confianza» (se ocultan con "
            "«Ocultar lo legítimo conocido»). Se añaden con clic derecho en cualquier lista.")

    def _clear_trust(self) -> None:
        if QMessageBox.question(self, "Atalaya", "¿Vaciar la lista de confianza?") == QMessageBox.Yes:
            trust.clear()
            self._update_trust()

    def _save(self) -> None:
        try:
            virustotal.save_key(self.key.text())
        except OSError as exc:
            QMessageBox.warning(self, "Atalaya", f"No se pudo guardar la clave: {exc}")
            return
        self.accept()
