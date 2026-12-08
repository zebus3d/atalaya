"""Vulnerabilidades: los fallos de seguridad publicados de los paquetes instalados.

Es lo que da arch-audit (o debsecan, dnf updateinfo…) pero en una tabla: un paquete por
fila, con su gravedad, la versión que lo arregla y los CVE, y abajo el detalle.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QStandardItemModel
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QHeaderView, QLabel, QPushButton,
                               QSplitter, QTreeView, QVBoxLayout, QWidget)

from ..services import vulns
from ..services.findings import Severity
from . import common, theme
from .workers import run_task


def _severity(level: int, fixable: bool) -> Severity:
    if not fixable:
        return Severity.INFO
    return Severity.MEDIUM if level >= 2 else Severity.LOW


LEVEL_SEVERITY = {0: Severity.INFO, 1: Severity.LOW, 2: Severity.MEDIUM, 3: Severity.HIGH}


MAX_CVE_DETAILS = 8


def _host(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).netloc or url


def _ref_url(ref: str, distro_family: str) -> str:
    if ref.startswith("AVG-") or (ref.startswith("CVE-") and distro_family == "arch"):
        return f"https://security.archlinux.org/{ref}"
    if ref.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{ref}"
    return ""


class VulnsPage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self.report: vulns.Report | None = None
        self._cves: dict[str, object] = {}   # CVE → CveInfo o texto de error
        self.loaded_once = False
        self.family = vulns.family(vulns.os_release())
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.addWidget(common.page_header(
            "Vulnerabilidades",
            "Programas instalados con fallos de seguridad publicados (CVE), como hace "
            "arch-audit o debsecan. Se descarga la lista de fallos de tu distribución y se "
            "compara aquí: no se envía a nadie qué tienes instalado."))

        bar = QHBoxLayout()
        self.refresh_btn = QPushButton("Comprobar ahora")
        self.refresh_btn.setObjectName("Primary")
        self.refresh_btn.clicked.connect(self.refresh)
        bar.addWidget(self.refresh_btn)
        self.only_fixable = QCheckBox("Solo los que se arreglan actualizando")
        self.only_fixable.setToolTip("Oculta los fallos que aún no tienen versión corregida:\n"
                                     "con esos no puedes hacer nada salvo esperar.")
        self.only_fixable.toggled.connect(lambda _on: self._fill())
        bar.addWidget(self.only_fixable)
        bar.addStretch(1)
        lay.addLayout(bar)

        self.summary = QLabel("Todavía no se ha comprobado.")
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.RichText)
        lay.addWidget(common.readable(self.summary))

        self.model = QStandardItemModel(0, 6)
        self.model.setHorizontalHeaderLabels(
            ["Paquete", "Gravedad", "Instalado", "Arreglado en", "Un atacante podría", "CVE"])
        self.view = QTreeView()
        self.view.setRootIsDecorated(False)
        self.view.setModel(self.model)
        self.view.setSortingEnabled(True)
        self.model.setSortRole(common.SEV_ROLE)
        theme.alternate_rows(self.view)
        self.view.setEditTriggers(QTreeView.NoEditTriggers)
        hdr = self.view.header()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setStretchLastSection(True)
        for col, w in enumerate((180, 90, 140, 140, 300)):
            self.view.setColumnWidth(col, w)
        self.view.selectionModel().currentRowChanged.connect(self._on_current)
        self.view.doubleClicked.connect(self._open_first)

        self.detail = common.ReadableBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(QDesktopServices.openUrl)
        split = QSplitter(Qt.Vertical)
        split.addWidget(self.view)
        split.addWidget(self.detail)
        split.setSizes([340, 360])
        lay.addWidget(split, 1)

    def _open_first(self, index) -> None:
        pkg = self.model.index(index.row(), 0).data(common.DATA_ROLE)
        vs = [v for v in self.report.vulns if v.package == pkg] if self.report and pkg else []
        refs = [r for v in vs for r in [v.advisory, *v.ids] if _ref_url(r, self.family)]
        if refs:
            QDesktopServices.openUrl(QUrl(_ref_url(refs[0], self.family)))

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self.loaded_once:
            self.loaded_once = True
            self.refresh()

    def refresh(self) -> None:
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Comprobando…")
        self.summary.setText("Descargando la lista de fallos de tu distribución (se guarda "
                             "unas horas para no repetirlo)…")
        run_task(lambda _p: vulns.check(), self._loaded, self._failed)

    def _failed(self, msg: str) -> None:
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("Comprobar ahora")
        self.summary.setText(f"No se pudo comprobar: {common.escape(msg.split(': ', 1)[-1])}")

    def _loaded(self, rep: vulns.Report) -> None:
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("Comprobar de nuevo")
        self.report = rep
        self._fill()

    def _groups(self) -> list[tuple[str, list[vulns.Vuln]]]:
        by_pkg: dict[str, list[vulns.Vuln]] = {}
        for v in self.report.vulns if self.report else []:
            by_pkg.setdefault(v.package, []).append(v)
        return sorted(by_pkg.items(),
                      key=lambda kv: (not any(v.fixed for v in kv[1]),
                                      -max(v.level for v in kv[1]), kv[0]))

    def _fill(self) -> None:
        rep = self.report
        self.model.removeRows(0, self.model.rowCount())
        self.detail.setHtml("")
        if rep is None:
            return
        e = common.escape
        if rep.error:
            self.summary.setText(f"<b>Sin comprobar:</b> {e(rep.error)}")
            return
        groups = self._groups()
        fixable = [g for g in groups if any(v.fixed for v in g[1])]
        unfixed = len(groups) - len(fixable)
        if rep.detail == "updates":
            head = (f"Tu distribución no publica avisos de seguridad. Hay "
                    f"{rep.updates or 0} actualizaciones pendientes.")
        elif not groups:
            head = (f"<b style='color:{theme.SEVERITY_COLOR[Severity.INFO]}'>● Ningún paquete "
                    f"instalado tiene fallos de seguridad conocidos.</b>")
        else:
            color = theme.SEVERITY_COLOR[Severity.MEDIUM if fixable else Severity.INFO]
            head = (f"<b style='color:{color}'>● {len(groups)} paquete"
                    f"{'s' if len(groups) != 1 else ''} con fallos conocidos</b>: "
                    f"{len(fixable)} se arregla{'n' if len(fixable) != 1 else ''} actualizando"
                    + (f" (<code>{e(rep.upgrade_cmd)}</code>)" if fixable and rep.upgrade_cmd else "")
                    + f", {unfixed} sin versión corregida todavía.")
        self.summary.setText(f"{head}<br><span style='color:{theme.MUTED}'>{e(rep.distro)} · "
                             f"Fuente: {e(rep.source)}</span>")

        for pkg, vs in groups:
            fix = any(v.fixed for v in vs)
            if self.only_fixable.isChecked() and not fix:
                continue
            level = max(v.level for v in vs)
            sev = _severity(level, fix)
            ids = sorted({i for v in vs for i in v.ids}, key=vulns.cve_sort_key)
            advs = sorted({v.advisory for v in vs if v.advisory})
            n = len(ids) or len(advs) or len(vs)
            fixed = max((v.fixed or "" for v in vs), key=len) or "sin arreglo"
            kinds = sorted({k.strip() for v in vs for k in v.kind.split(",") if k.strip()})
            a = common.text_item(pkg, sort=pkg)
            a.setData(pkg, common.DATA_ROLE)
            b = common.text_item(f"● {vulns.LEVEL_TEXT[level]}", sort=level * 2 + fix)
            # El color de la gravedad es la del fallo; el fondo de la fila, si puedes arreglarlo.
            b.setForeground(QBrush(theme.severity_qcolor(LEVEL_SEVERITY[level])))
            c = common.text_item(vs[0].installed, sort=vs[0].installed)
            d = common.text_item(fixed, sort=fixed)
            if not fix:
                d.setForeground(QBrush(QColor(theme.MUTED)))
            k = common.text_item("; ".join(kinds), "; ".join(kinds), sort="; ".join(kinds))
            refs = ids or advs
            label = (refs[-1] + (f"  (+{n - 1})" if n > 1 else "")) if refs else f"{n}"
            f = common.text_item(label, ", ".join(refs) + "\nDoble clic: abrir el aviso en el navegador.",
                                 sort=n)
            f.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            row = [a, b, c, d, k, f]
            common.tint_row(row, sev)
            self.model.appendRow(row)

    def _on_current(self, current, _prev) -> None:
        pkg = self.model.index(current.row(), 0).data(common.DATA_ROLE)
        if not pkg or not self.report:
            return
        self._render(pkg)
        ids = self._cve_ids(pkg)
        todo = [c for c in ids[:MAX_CVE_DETAILS] if c not in self._cves]
        if todo:
            arch = self.family == "arch"

            def work(_p):
                out = {}
                for c in todo:
                    try:
                        out[c] = vulns.cve_details(c, arch)
                    except (OSError, ValueError) as exc:
                        out[c] = f"No se pudo descargar la descripción ({exc})."
                return out

            run_task(work, lambda res, p=pkg: self._details_loaded(p, res))

    def _details_loaded(self, pkg: str, res: dict) -> None:
        self._cves.update(res)
        cur = self.view.currentIndex()
        if cur.isValid() and self.model.index(cur.row(), 0).data(common.DATA_ROLE) == pkg:
            self._render(pkg)

    def _cve_ids(self, pkg: str) -> list[str]:
        vs = [v for v in self.report.vulns if v.package == pkg] if self.report else []
        return sorted({i for v in vs for i in v.ids if vulns.CVE_RE.match(i)},
                      key=vulns.cve_sort_key, reverse=True)

    def _render(self, pkg: str) -> None:
        vs = [v for v in self.report.vulns if v.package == pkg]
        e = common.escape
        html = [f"<h3>{e(pkg)} {e(vs[0].installed)}</h3>"]
        if any(v.fixed for v in vs):
            fixed = max((v.fixed or "" for v in vs), key=len)
            html.append(f"<p>Está arreglado en <b>{e(fixed)}</b>. Se soluciona actualizando"
                        + (f": <code>{e(self.report.upgrade_cmd)}</code>" if self.report.upgrade_cmd else "")
                        + ".</p>")
        else:
            html.append("<p>Aún no hay versión corregida publicada. Mantén el sistema al día. "
                        + " ".join(e(n) for n in self.report.notes) + "</p>")
        for v in vs:
            refs = [r for r in [v.advisory, *v.ids] if r]
            links = ", ".join(f"<a href='{_ref_url(r, self.family)}'>{e(r)}</a>"
                              if _ref_url(r, self.family) else e(r) for r in refs)
            what = f" Un atacante podría {e(v.kind)}." if v.kind else ""
            title = f"{e(v.title)}. " if v.title else ""
            html.append(f"<p><b>Gravedad {vulns.LEVEL_TEXT[v.level]}.</b> {title}{what}"
                        f"<br>{links}</p>")
        ids = self._cve_ids(pkg)
        if ids:
            html.append(f"<h3>Qué es cada fallo</h3><p style='color:{theme.MUTED}'>Descripción "
                        "original (en inglés). Para descargarla solo se envía el número del CVE, "
                        "nunca qué tienes instalado.</p>")
        for c in ids[:MAX_CVE_DETAILS]:
            links = " · ".join(f"<a href='{u}'>{name}</a>" for name, u in vulns.cve_urls(c).items()
                               if name != "Arch" or self.family == "arch")
            info = self._cves.get(c)
            html.append(f"<p><b>{e(c)}</b> — {links}<br>")
            if info is None:
                html.append(f"<span style='color:{theme.MUTED}'>Cargando la descripción…</span>")
            elif isinstance(info, str):
                html.append(f"<span style='color:{theme.MUTED}'>{e(info)}</span>")
            else:
                facts = [x for x in (f"Permite {e(info.kind)}" if info.kind else "",
                                     f"Ataque {e(info.vector)}" if info.vector else "") if x]
                if facts:
                    html.append("<i>" + ". ".join(facts) + ".</i><br>")
                html.append(e(info.description or "Sin descripción publicada."))
                if info.references:
                    html.append("<br>Más información: " + ", ".join(
                        f"<a href='{e(r)}'>{e(_host(r))}</a>" for r in info.references[:5]))
            html.append("</p>")
        if len(ids) > MAX_CVE_DETAILS:
            html.append(f"<p style='color:{theme.MUTED}'>Y {len(ids) - MAX_CVE_DETAILS} más: "
                        + ", ".join(f"<a href='{vulns.cve_urls(c)['NVD']}'>{e(c)}</a>"
                                    for c in ids[MAX_CVE_DETAILS:]) + "</p>")
        bar = self.detail.verticalScrollBar().value()
        self.detail.setHtml("".join(html))
        self.detail.verticalScrollBar().setValue(bar)
