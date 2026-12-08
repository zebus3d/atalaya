"""Piezas compartidas por las páginas: cabecera, aviso, celdas de gravedad, abrir rutas."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from PySide6.QtCore import QSortFilterProxyModel, Qt, QUrl
from PySide6.QtGui import QBrush, QDesktopServices, QStandardItem
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QMessageBox, QTextBrowser,
                               QTextEdit, QVBoxLayout, QWidget)

from ..services.findings import Flag, Severity
from . import theme

SEV_ROLE = Qt.UserRole + 1     # gravedad numérica, para ordenar
DATA_ROLE = Qt.UserRole + 2    # objeto de servicio asociado a la fila
GROUP_ROLE = Qt.UserRole + 3   # clave estable de una fila de grupo (no cambia con el recuento)


def page_header(title: str, help_text: str) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 6)
    t = QLabel(title)
    t.setObjectName("PageTitle")
    h = QLabel(help_text)
    h.setObjectName("PageHelp")
    h.setWordWrap(True)
    lay.addWidget(t)
    lay.addWidget(readable(h))
    return w


def banner(text: str) -> QFrame:
    f = QFrame()
    f.setObjectName("Banner")
    lay = QHBoxLayout(f)
    lay.setContentsMargins(12, 8, 12, 8)
    lab = QLabel(text)
    lab.setWordWrap(True)
    lay.addWidget(lab)
    return f


READABLE_WIDTH = 860  # px: ~90 caracteres a 10,5 pt; más largo se lee mal


def readable(label: QLabel) -> QWidget:
    """Limita una etiqueta con ajuste de línea a un ancho cómodo de lectura.

    Va dentro de una fila con hueco flexible a la derecha: si se pusiera solo
    setMaximumWidth, Qt calcula el alto para el ancho de la ventana y la última línea
    sale cortada (medido en la captura del Resumen).
    """
    label.setMaximumWidth(READABLE_WIDTH)
    box = QWidget()
    box.setStyleSheet("background: transparent;")
    row = QHBoxLayout(box)
    row.setContentsMargins(0, 0, 0, 0)
    row.addWidget(label, 1)
    row.addStretch(0)
    return box


class ReadableBrowser(QTextBrowser):
    """QTextBrowser con interlineado y líneas de ancho cómodo aunque el panel sea ancho."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.document().setDefaultStyleSheet(theme.doc_css())
        self.document().setDocumentMargin(10)
        self.setLineWrapMode(QTextEdit.FixedPixelWidth)
        self.setLineWrapColumnOrWidth(READABLE_WIDTH)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        width = min(READABLE_WIDTH, max(200, self.viewport().width() - 24))
        if self.lineWrapColumnOrWidth() != width:
            self.setLineWrapColumnOrWidth(width)


def severity_item(sev: Severity) -> QStandardItem:
    """Celda «● Peligro» con su color, ordenable por gravedad."""
    item = QStandardItem(f"● {theme.SEVERITY_TEXT[sev]}")
    item.setForeground(QBrush(theme.severity_qcolor(sev)))
    item.setData(int(sev), SEV_ROLE)
    item.setToolTip(theme.SEVERITY_HELP[sev])
    item.setEditable(False)
    return item


def text_item(text: str, tooltip: str = "", sort: object = None) -> QStandardItem:
    item = QStandardItem(text)
    item.setEditable(False)
    if tooltip:
        item.setToolTip(tooltip)
    if sort is not None:
        item.setData(sort, SEV_ROLE)
        if isinstance(sort, (int, float)) and not isinstance(sort, bool):
            item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)  # números a la derecha
    return item


def tint_row(items: list[QStandardItem], sev: Severity) -> None:
    """Fondo suave en las filas que merecen atención; las normales se quedan limpias."""
    if sev < Severity.LOW:
        return
    # Tintes suaves: los colores de estado siguen ≥ 4,5:1 encima (medido).
    brush = QBrush(theme.severity_qcolor(sev, 26 if sev == Severity.LOW else 40))
    for it in items:
        it.setBackground(brush)


def flags_html(flags: list[Flag]) -> str:
    if not flags:
        return f"<p style='color:{theme.SEVERITY_COLOR[Severity.INFO]}'>Nada sospechoso.</p>"
    rows = []
    for f in sorted(flags, key=lambda f: -f.severity):
        color = theme.SEVERITY_COLOR[f.severity]
        rows.append(f"<p><b style='color:{color}'>● {theme.SEVERITY_TEXT[f.severity]}</b>"
                    f" — {escape(f.reason)}</p>")
    return "".join(rows)


def add_analyze_action(menu, main, exe: str) -> None:
    """«Analizar este binario…» como primera opción del menú, en negrita y con separador."""
    from PySide6.QtGui import QAction, QIcon
    act = QAction(QIcon.fromTheme("system-search"), "Analizar este binario…", menu)
    act.setToolTip(f"{exe}\nCadenas, pseudocódigo, grafo, parches y VirusTotal.")
    font = act.font()
    font.setBold(True)
    act.setFont(font)
    act.triggered.connect(lambda: main.analyze_file(exe))
    first = menu.actions()[0] if menu.actions() else None
    menu.insertAction(first, act)
    if first is not None:
        menu.insertSeparator(first)
    menu.setToolTipsVisible(True)


def escape(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


class SeverityProxy(QSortFilterProxyModel):
    """Filtro de texto + «solo lo sospechoso», recursivo para los árboles."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.min_severity = Severity.INFO
        self.setSortRole(SEV_ROLE)
        self.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.setFilterKeyColumn(-1)
        self.setRecursiveFilteringEnabled(True)

    def set_min_severity(self, sev: Severity) -> None:
        self.min_severity = sev
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent) -> bool:
        if self.min_severity > Severity.INFO:
            idx = self.sourceModel().index(row, 0, parent)
            sev = idx.data(SEV_ROLE)
            if sev is None or sev < self.min_severity:
                return False
        return super().filterAcceptsRow(row, parent)

    def lessThan(self, left, right) -> bool:
        a, b = left.data(SEV_ROLE), right.data(SEV_ROLE)
        if a is not None and b is not None:
            return a < b
        return (left.data() or "").lower() < (right.data() or "").lower()


def clean_env() -> dict[str, str]:
    """Entorno para lanzar programas externos sin heredar rutas de un empaquetado."""
    env = dict(os.environ)
    if "LD_LIBRARY_PATH_ORIG" in env:
        env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")
    else:
        env.pop("LD_LIBRARY_PATH", None)
    for var in ("LD_PRELOAD", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH"):
        env.pop(var, None)
    return env


def open_folder(path: str, parent: QWidget | None = None) -> None:
    """Abre la carpeta que contiene `path` en el gestor de archivos (seleccionándolo si se puede)."""
    p = Path(path.removesuffix(" (deleted)"))
    target = p if p.is_dir() else p.parent
    if not target.exists():
        QMessageBox.information(parent, "Atalaya", f"La carpeta ya no existe:\n{target}")
        return
    if p.is_file() and _has("dbus-send"):
        try:  # Freedesktop FileManager1: abre la carpeta con el fichero seleccionado.
            subprocess.Popen(
                ["dbus-send", "--session", "--dest=org.freedesktop.FileManager1",
                 "--type=method_call", "/org/freedesktop/FileManager1",
                 "org.freedesktop.FileManager1.ShowItems",
                 f"array:string:{QUrl.fromLocalFile(str(p)).toString()}", "string:"],
                env=clean_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            pass
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))


def open_file(path: str) -> None:
    QDesktopServices.openUrl(QUrl.fromLocalFile(path))


def _has(cmd: str) -> bool:
    from shutil import which
    return which(cmd) is not None


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
