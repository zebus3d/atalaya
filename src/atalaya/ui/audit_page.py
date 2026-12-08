"""Página de auditoría: comprobaciones del sistema, una a una o todas."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QStandardItemModel
from PySide6.QtWidgets import (QHBoxLayout, QHeaderView, QLabel, QPushButton, QSplitter,
                               QTreeView, QVBoxLayout, QWidget)

from ..services import audit
from ..services.findings import AuditFinding, Severity
from . import common, theme
from .workers import run_task


class AuditPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self.results: dict[str, list[AuditFinding]] = {}
        self.running: set[str] = set()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.addWidget(common.page_header(
            "Auditoría",
            "Comprobaciones rápidas de la configuración de seguridad del sistema. Pulsa "
            "«Comprobar todo» o una comprobación concreta. La de integridad de paquetes es "
            "lenta (varios minutos) y por eso va aparte."))
        bar = QHBoxLayout()
        self.run_all = QPushButton("Comprobar todo")
        self.run_all.setObjectName("Primary")
        self.run_all.setToolTip("Lanza todas las comprobaciones salvo la de integridad (lenta).")
        self.run_all.clicked.connect(lambda: self.run([c for c in audit.CHECKS if not c.slow]))
        bar.addWidget(self.run_all)
        self.run_slow = QPushButton("Comprobar la integridad de los paquetes (lento)")
        self.run_slow.setToolTip("Compara cada binario del sistema con el original del paquete.\n"
                                 "Detecta programas del sistema sustituidos por un atacante.")
        self.run_slow.clicked.connect(lambda: self.run([c for c in audit.CHECKS if c.slow]))
        bar.addWidget(self.run_slow)
        bar.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        bar.addWidget(self.status)
        lay.addLayout(bar)

        self.model = QStandardItemModel(0, 2)
        self.model.setHorizontalHeaderLabels(["Comprobación", "Resultado"])
        self.view = QTreeView()
        self.view.setModel(self.model)
        theme.alternate_rows(self.view)
        self.view.setEditTriggers(QTreeView.NoEditTriggers)
        self.view.header().setSectionResizeMode(0, QHeaderView.Interactive)
        self.view.header().setStretchLastSection(True)
        self.view.setColumnWidth(0, 300)
        self.view.selectionModel().currentRowChanged.connect(self._on_current)
        self.view.doubleClicked.connect(self._on_double)

        self.detail = common.ReadableBrowser()
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.view)
        split.addWidget(self.detail)
        split.setSizes([480, 180])
        lay.addWidget(split, 1)
        self._rebuild()

    def _rebuild(self) -> None:
        self.model.removeRows(0, self.model.rowCount())
        for check in audit.CHECKS:
            findings = self.results.get(check.key)
            if check.key in self.running:
                summary, sev = "Comprobando…", None
            elif findings is None:
                summary, sev = "Sin comprobar (doble clic para lanzarla)", None
            else:
                sev = max((f.severity for f in findings), default=Severity.INFO)
                bad = [f for f in findings if f.severity > Severity.INFO]
                summary = (f"{len(bad)} cosas que revisar" if len(bad) > 1 else
                           bad[0].title if bad else findings[0].title if findings else "Correcto")
            head = common.text_item(check.title, check.help)
            head.setData(check.key, common.DATA_ROLE)
            res = common.text_item(summary)
            if sev is not None:
                res.setForeground(theme.severity_qcolor(sev))
                res.setText(f"● {summary}")
            for f in findings or []:
                a = common.text_item(f.title, f.detail)
                a.setData(f, common.DATA_ROLE)
                b = common.severity_item(f.severity)
                common.tint_row([a, b], f.severity)
                head.appendRow([a, b])
            self.model.appendRow([head, res])
        self.view.expandAll()

    def run(self, checks: list[audit.Check]) -> None:
        for check in checks:
            if check.key in self.running:
                continue
            self.running.add(check.key)
            run_task(lambda _p, c=check: audit.run_check(c),
                     lambda res, c=check: self._done(c, res),
                     lambda msg, c=check: self._done(c, [AuditFinding(c.key, Severity.LOW,
                                                                      "Falló", msg)]))
        self._update_status()
        self._rebuild()

    def _done(self, check: audit.Check, res: list[AuditFinding]) -> None:
        self.running.discard(check.key)
        self.results[check.key] = res
        self._update_status()
        self._rebuild()

    def _update_status(self) -> None:
        self.status.setText(f"{len(self.running)} comprobaciones en marcha…" if self.running else "")
        self.run_all.setEnabled(not any(not c.slow and c.key in self.running for c in audit.CHECKS))
        self.run_slow.setEnabled(not any(c.slow and c.key in self.running for c in audit.CHECKS))

    def _on_current(self, current, _prev) -> None:
        obj = self.model.index(current.row(), 0, current.parent()).data(common.DATA_ROLE)
        if isinstance(obj, AuditFinding):
            color = theme.SEVERITY_COLOR[obj.severity]
            self.detail.setHtml(
                f"<h3>{common.escape(obj.title)}</h3><p><b style='color:{color}'>● "
                f"{theme.SEVERITY_TEXT[obj.severity]}</b> — {theme.SEVERITY_HELP[obj.severity]}</p>"
                f"<p>{common.escape(obj.detail).replace(chr(10), '<br>')}</p>"
                + ("<p><i>Doble clic para ver la lista completa en «Vulnerabilidades».</i></p>"
                   if obj.check == "vulns" else ""))
        elif isinstance(obj, str):
            check = next(c for c in audit.CHECKS if c.key == obj)
            self.detail.setHtml(f"<h3>{common.escape(check.title)}</h3><p>{common.escape(check.help)}</p>")

    def _on_double(self, index) -> None:
        obj = self.model.index(index.row(), 0, index.parent()).data(common.DATA_ROLE)
        if isinstance(obj, str):
            self.run([c for c in audit.CHECKS if c.key == obj])
        elif isinstance(obj, AuditFinding) and obj.check == "vulns":
            self.main.go("vulns")

    def set_results(self, results: dict[str, list[AuditFinding]]) -> None:
        """Lo llama el Resumen para no repetir las comprobaciones que ya hizo."""
        self.results.update(results)
        self._rebuild()
