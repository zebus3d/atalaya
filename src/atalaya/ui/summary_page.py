"""Resumen: un botón, un veredicto y una lista corta de lo que hay que mirar.

Es la página de entrada, pensada para quien no sabe nada de seguridad: dice en una
frase cómo está el equipo y, para cada cosa rara, qué es y dónde mirarla.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPalette
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QProgressBar, QPushButton,
                               QScrollArea, QVBoxLayout, QWidget)

from ..services import audit, autoruns, network, pkgowner, processes
from ..services.findings import AuditFinding, Severity
from . import common, theme
from .workers import run_task

MAX_CARDS = 60


ACCENT_BLUE = "#2b6cb0"


@dataclass
class Item:
    severity: Severity
    where: str        # clave de la página a la que lleva el botón «Ver»
    where_label: str
    title: str
    detail: str


@dataclass
class Result:
    items: list[Item]
    audit: dict[str, list[AuditFinding]]
    denied: int
    seconds: float
    counts: dict[str, int]


def analyze(progress) -> Result:
    t0 = time.monotonic()
    items: list[Item] = []
    progress("Leyendo la lista de paquetes de la distribución…")
    pkgowner.load()

    progress("Revisando los programas en marcha…")
    procs = processes.snapshot()
    for p in procs:
        if p.severity >= Severity.LOW and not p.hideable:
            items.append(Item(p.severity, "processes", "Procesos", f"Proceso «{p.name}» (PID {p.pid})",
                              "; ".join(f.reason for f in p.flags)))

    progress("Revisando las conexiones de red…")
    conns = network.snapshot()
    for c in conns:
        if c.severity >= Severity.LOW and not c.hideable:
            items.append(Item(c.severity, "network", "Red",
                              f"Conexión de «{c.process or '?'}» ({c.raddr or c.laddr}:{c.rport or c.lport})",
                              "; ".join(f.reason for f in c.flags)))

    progress("Revisando lo que arranca solo…")
    scan = autoruns.scan_all(lambda step: progress(f"Revisando lo que arranca solo: {step}…"))
    for e in scan.entries:
        if e.severity >= Severity.LOW and not e.hideable:
            items.append(Item(e.severity, "autoruns", "Autoarranque", f"{e.category}: {e.name}",
                              "; ".join(f.reason for f in e.flags)))

    results: dict[str, list[AuditFinding]] = {}
    for check in audit.CHECKS:
        if check.slow:
            continue
        progress(f"Comprobando: {check.title}…")
        res = audit.run_check(check)
        results[check.key] = res
        for f in res:
            if f.severity >= Severity.LOW:
                where = ("vulns", "Vulnerabilidades") if check.key == "vulns" else ("audit", "Auditoría")
                items.append(Item(f.severity, *where, f.title, f.detail))

    items.sort(key=lambda i: -i.severity)
    return Result(items, results, len(scan.denied), time.monotonic() - t0,
                  {"procesos": len(procs), "conexiones": len(conns), "arranque": len(scan.entries)})


class SummaryPage(QWidget):
    navigate = Signal(str)

    def __init__(self, main):
        super().__init__()
        self.main = main
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 18, 22, 18)
        outer.addWidget(common.page_header(
            "Resumen",
            "Revisa tu equipo en busca de programas, conexiones y configuraciones sospechosas. "
            "No cambia nada por su cuenta: solo mira, te explica lo que encuentra y, si tú "
            "lo pides con el clic derecho, detiene o desactiva lo que elijas."))

        hero = QFrame()
        hero.setFrameShape(QFrame.StyledPanel)
        hl = QVBoxLayout(hero)
        hl.setContentsMargins(24, 22, 24, 22)
        self.status = QLabel("Todavía no has analizado el equipo")
        self.status.setObjectName("BigStatus")
        self.status.setWordWrap(True)
        self.sub = QLabel("Tarda unos 15 segundos. Puedes seguir usando el ordenador mientras.")
        self.sub.setObjectName("Muted")
        self.sub.setWordWrap(True)
        hl.addWidget(self.status)
        hl.addWidget(common.readable(self.sub))
        row = QHBoxLayout()
        self.go = QPushButton(QIcon.fromTheme("system-search"), "Analizar mi equipo")
        big = self.go.font()
        big.setPointSizeF(big.pointSizeF() * 1.2)
        big.setWeight(QFont.DemiBold)
        self.go.setFont(big)
        self.go.setIconSize(QSize(22, 22))
        self.go.setMinimumHeight(44)
        self.go.setDefault(True)
        self._paint_accent()
        self.go.setCursor(Qt.PointingHandCursor)
        self.go.setToolTip("Revisa procesos, red, autoarranque y configuración de seguridad.")
        self.go.clicked.connect(self.start)
        row.addWidget(self.go)
        row.addStretch(1)
        hl.addLayout(row)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        hl.addWidget(self.progress)
        outer.addWidget(hero)

        legend = QLabel("<br>".join(
            f"<span style='color:{theme.SEVERITY_COLOR[s]}'>● {theme.SEVERITY_TEXT[s]}</span>"
            f"<span style='color:{theme.MUTED}'>: {theme.SEVERITY_HELP[s]}</span>"
            for s in reversed(Severity)))
        legend.setTextFormat(Qt.RichText)
        legend.setWordWrap(True)
        legend.setContentsMargins(4, 10, 4, 6)
        outer.addWidget(legend)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.list_host = QWidget()
        self.list_host.setAutoFillBackground(True)
        self.list_lay = QVBoxLayout(self.list_host)
        self.list_lay.setContentsMargins(0, 0, 0, 0)
        self.list_lay.setSpacing(0)
        self.list_lay.addStretch(1)
        self.scroll.setWidget(self.list_host)
        outer.addWidget(self.scroll, 1)
        self._rows: list[QFrame] = []
        self.restyle()

    def restyle(self) -> None:
        """Fondo de lista y filas alternas, como las tablas de las demás pestañas."""
        _fill(self.list_host, QPalette.Base)
        for i, row in enumerate(self._rows):
            _fill(row, QPalette.Base if i % 2 == 0 else None)

    def _paint_accent(self) -> None:
        """Botón principal en azul con texto blanco (5,4:1).

        Por paleta y no por QSS, para que Breeze lo siga dibujando con su forma nativa.
        Desactivado (mientras analiza) conserva el aspecto gris del tema.
        """
        pal = self.go.palette()
        for group in (QPalette.Active, QPalette.Inactive):
            pal.setColor(group, QPalette.Button, QColor(ACCENT_BLUE))
            pal.setColor(group, QPalette.ButtonText, QColor("#ffffff"))
        self.go.setPalette(pal)

    def start(self) -> None:
        self.go.setEnabled(False)
        self.progress.setVisible(True)
        self.status.setText("Analizando…")
        self._clear()
        run_task(analyze, self._done, self._failed, self.sub.setText)

    def _failed(self, msg: str) -> None:
        self.go.setEnabled(True)
        self.progress.setVisible(False)
        self.status.setText("El análisis ha fallado")
        self.sub.setText(msg)

    def _clear(self) -> None:
        self._rows.clear()
        while self.list_lay.count() > 1:
            w = self.list_lay.takeAt(0).widget()
            if w:
                w.setParent(None)
                w.deleteLater()

    def _done(self, r: Result) -> None:
        self.go.setEnabled(True)
        self.go.setText("Volver a analizar")
        self.progress.setVisible(False)
        self.main.audit_page.set_results(r.audit)
        high = [i for i in r.items if i.severity == Severity.HIGH]
        medium = [i for i in r.items if i.severity == Severity.MEDIUM]
        low = [i for i in r.items if i.severity == Severity.LOW]
        if high:
            color, text = theme.SEVERITY_COLOR[Severity.HIGH], \
                f"Hay {len(high)} cosa{'s' if len(high) > 1 else ''} que parece{'n' if len(high) > 1 else ''} peligrosa{'s' if len(high) > 1 else ''}"
        elif medium:
            color, text = theme.SEVERITY_COLOR[Severity.MEDIUM], \
                f"Hay {len(medium)} cosa{'s' if len(medium) > 1 else ''} sospechosa{'s' if len(medium) > 1 else ''} que conviene revisar"
        elif low:
            color, text = theme.SEVERITY_COLOR[Severity.INFO], "Todo parece en orden"
        else:
            color, text = theme.SEVERITY_COLOR[Severity.INFO], "Todo parece en orden"
        self.status.setText(f"<span style='color:{color}'>{text}</span>")
        c = r.counts
        sub = (f"Revisados {c['procesos']} procesos, {c['conexiones']} conexiones y {c['arranque']} "
               f"elementos de arranque en {r.seconds:.0f} s.")
        if low:
            sub += f" Hay {len(low)} detalle{'s' if len(low) > 1 else ''} menor{'es' if len(low) > 1 else ''} abajo, casi siempre inofensivos."
        if r.denied:
            sub += (f" Sin permisos de administrador no se han podido leer {r.denied} sitios; "
                    "desbloquea el modo administrador (arriba) para revisarlo todo.")
        self.sub.setText(sub)
        for item in r.items[:MAX_CARDS]:
            card = self._card(item)
            self._rows.append(card)
            self.list_lay.insertWidget(self.list_lay.count() - 1, card)
        self.restyle()
        if len(r.items) > MAX_CARDS:
            more = QLabel(f"… y {len(r.items) - MAX_CARDS} más en sus pestañas.")
            more.setObjectName("Muted")
            self.list_lay.insertWidget(self.list_lay.count() - 1, more)

    def _card(self, item: Item) -> QFrame:
        card = QFrame()
        card.setAutoFillBackground(True)
        lay = QHBoxLayout(card)
        lay.setContentsMargins(14, 6, 14, 6)
        dot = QLabel(f"● {theme.SEVERITY_TEXT[item.severity]}")
        dot.setStyleSheet(f"color: {theme.SEVERITY_COLOR[item.severity]}; font-weight: 600;")
        dot.setFixedWidth(110)
        dot.setToolTip(theme.SEVERITY_HELP[item.severity])
        lay.addWidget(dot, 0, Qt.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(1)
        t = QLabel(common.escape(item.title))
        t.setObjectName("CardTitle")
        t.setWordWrap(True)
        d = QLabel(item.detail)
        d.setObjectName("Muted")
        d.setWordWrap(True)
        d.setTextFormat(Qt.PlainText)
        text.addWidget(t)
        text.addWidget(common.readable(d))
        lay.addLayout(text, 1)
        btn = QPushButton(f"Ver en {item.where_label}")
        btn.setToolTip("Abre la pestaña donde está, con más detalle y acciones.")
        btn.clicked.connect(lambda: self.navigate.emit(item.where))
        lay.addWidget(btn, 0, Qt.AlignTop)
        return card


def _fill(widget: QWidget, role) -> None:
    """Pinta el fondo del widget con el Base del tema, o con la fila alterna (role None)."""
    color = widget.palette().color(QPalette.Base) if role is not None else QColor(theme.ALT_ROW)
    pal = widget.palette()
    pal.setColor(QPalette.Window, color)
    widget.setPalette(pal)
