"""Analizar un fichero: huella (hash), VirusTotal y cadenas de texto."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, QUrl
from PySide6.QtGui import QBrush, QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QMessageBox, QPushButton, QSpinBox, QTableView,
                               QTabWidget, QVBoxLayout, QWidget)

from ..services import describe, pkgowner, strings, virustotal
from ..services.findings import Severity
from . import common, theme
from .code_tabs import CapabilitiesTab, CodeTab, ScriptTab, detect_kind, load_target
from .workers import run_task


class StringsModel(QAbstractTableModel):
    HEAD = ["Posición", "Tipo", "Pista", "Texto"]

    def __init__(self):
        super().__init__()
        self.rows: list[strings.FoundString] = []

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 4

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.HEAD[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        s = self.rows[index.row()]
        col = index.column()
        if role == Qt.DisplayRole:
            return (f"0x{s.offset:08x}", s.encoding, s.tag, s.text[:500])[col]
        if role == Qt.ToolTipRole and col == 3 and len(s.text) > 80:
            return s.text[:2000]
        if role == Qt.ForegroundRole and s.tag and col == 2:
            return QBrush(theme.severity_qcolor(Severity.MEDIUM))
        if role == Qt.UserRole:
            return s
        return None


class StringsProxy(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.only_tagged = False
        self.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.setFilterKeyColumn(3)

    def filterAcceptsRow(self, row, parent):
        if self.only_tagged and not self.sourceModel().rows[row].tag:
            return False
        return super().filterAcceptsRow(row, parent)


class FilePage(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self.path: Path | None = None
        self.sha256 = ""
        self.setAcceptDrops(True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.addWidget(common.page_header(
            "Analizar un fichero o binario",
            "Arrastra aquí un fichero (o elige uno) para ver su huella digital, consultar en "
            "VirusTotal si algún antivirus lo conoce como malware, leer el texto que lleva "
            "dentro (strings) y ver su código como ensamblador o pseudocódigo C (al estilo de "
            "Ghidra). Consultar la huella NO envía el fichero a ningún sitio."))

        row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Ruta del fichero… (o arrástralo a esta ventana)")
        self.path_edit.returnPressed.connect(lambda: self.load(self.path_edit.text()))
        row.addWidget(self.path_edit, 1)
        pick = QPushButton("Elegir fichero…")
        pick.clicked.connect(self._pick)
        row.addWidget(pick)
        lay.addLayout(row)

        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        # --- Pestaña resumen + VirusTotal
        info = QWidget()
        il = QVBoxLayout(info)
        self.info = common.ReadableBrowser()
        self.info.setOpenLinks(False)
        self.info.anchorClicked.connect(self._on_link)
        il.addWidget(self.info, 1)
        vt_row = QHBoxLayout()
        self.vt_lookup = QPushButton("Consultar en VirusTotal (solo la huella)")
        self.vt_lookup.setObjectName("Primary")
        self.vt_lookup.setToolTip("Envía solo el SHA-256 del fichero. Si VirusTotal ya lo\n"
                                  "analizó antes, verás qué opinan ~70 antivirus.")
        self.vt_lookup.clicked.connect(self._lookup)
        self.vt_upload = QPushButton("Subir el fichero a VirusTotal…")
        self.vt_upload.setToolTip("Envía el fichero completo para que lo analicen.\n"
                                  "Pide confirmación: el fichero deja de ser privado.")
        self.vt_upload.clicked.connect(self._upload)
        vt_row.addWidget(self.vt_lookup)
        vt_row.addWidget(self.vt_upload)
        vt_row.addStretch(1)
        il.addLayout(vt_row)
        self.tabs.addTab(info, "Resumen y VirusTotal")
        self.caps = CapabilitiesTab()
        self.caps.setOpenLinks(False)
        self.caps.anchorClicked.connect(self._on_link)
        self.code_tab = CodeTab()
        self.script_tab = ScriptTab()
        self.kind, self.interp = "", ""

        # --- Pestaña cadenas
        st = QWidget()
        sl = QVBoxLayout(st)
        bar = QHBoxLayout()
        self.str_filter = QLineEdit()
        self.str_filter.setPlaceholderText("Filtrar cadenas…")
        self.str_filter.setClearButtonEnabled(True)
        self.str_filter.textChanged.connect(lambda t: self.str_proxy.setFilterFixedString(t))
        bar.addWidget(self.str_filter, 1)
        self.only_tagged = QCheckBox("Solo las interesantes")
        self.only_tagged.setToolTip("URLs, IPs, órdenes de shell, rutas de credenciales,\n"
                                    "referencias a persistencia o a criptomonedas.")
        self.only_tagged.toggled.connect(self._toggle_tagged)
        bar.addWidget(self.only_tagged)
        bar.addWidget(QLabel("Longitud mínima"))
        self.min_len = QSpinBox()
        self.min_len.setRange(3, 64)
        self.min_len.setValue(5)
        self.min_len.valueChanged.connect(lambda _v: self._load_strings())
        bar.addWidget(self.min_len)
        sl.addLayout(bar)
        self.str_model = StringsModel()
        self.str_proxy = StringsProxy()
        self.str_proxy.setSourceModel(self.str_model)
        self.str_view = QTableView()
        self.str_view.setModel(self.str_proxy)
        theme.alternate_rows(self.str_view)
        self.str_view.verticalHeader().setVisible(False)
        self.str_view.horizontalHeader().setStretchLastSection(True)
        self.str_view.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.str_view.setColumnWidth(0, 110)
        self.str_view.setColumnWidth(1, 70)
        self.str_view.setColumnWidth(2, 110)
        sl.addWidget(self.str_view, 1)
        self.str_status = QLabel("")
        self.str_status.setObjectName("Muted")
        sl.addWidget(self.str_status)
        self.strings_tab = st
        self.tabs.addTab(st, "Cadenas de texto (strings)")
        self.tabs.addTab(self.code_tab, "Pseudocódigo y ensamblador")
        self.tabs.addTab(self.script_tab, "Código del script")
        self.tabs.addTab(self.caps, "Qué puede hacer")

        # --- Pestaña buscar un hash a mano
        hw = QWidget()
        hl = QVBoxLayout(hw)
        hl.addWidget(QLabel("¿Tienes ya una huella SHA-256? Pégala aquí para consultarla:"))
        hrow = QHBoxLayout()
        self.hash_edit = QLineEdit()
        self.hash_edit.setPlaceholderText("SHA-256 (64 caracteres hexadecimales)")
        hrow.addWidget(self.hash_edit, 1)
        hb = QPushButton("Consultar")
        hb.clicked.connect(lambda: self._lookup(self.hash_edit.text()))
        hrow.addWidget(hb)
        hl.addLayout(hrow)
        hl.addStretch(1)
        self.tabs.addTab(hw, "Buscar una huella")

        self._set_enabled(False)
        self._show_tabs_for("")
        self.info.setHtml(f"<p style='color:{theme.MUTED}'>Todavía no has elegido ningún fichero.</p>")

    # --- carga ---------------------------------------------------------------------------
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event):
        urls = [u for u in event.mimeData().urls() if u.isLocalFile()]
        if urls:
            self.load(urls[0].toLocalFile())

    def _pick(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Elegir un fichero para analizar")
        if path:
            self.load(path)

    def _set_enabled(self, on: bool) -> None:
        self.vt_lookup.setEnabled(on)
        self.vt_upload.setEnabled(on)

    def load(self, path: str) -> None:
        p = Path(path.strip()).expanduser()
        if not p.is_file():
            QMessageBox.warning(self, "Atalaya", f"No es un fichero que se pueda leer:\n{p}")
            return
        if not os.access(p, os.R_OK):
            QMessageBox.warning(self, "Atalaya", "No tienes permiso para leer ese fichero.")
            return
        try:
            kind, interp = detect_kind(p)
        except OSError as exc:
            QMessageBox.warning(self, "Atalaya", f"No se pudo leer el fichero:\n{exc.strerror}")
            return
        self.path = p
        self.kind, self.interp = kind, interp
        self.sha256 = ""
        self._show_tabs_for(kind)
        self.path_edit.setText(str(p))
        self._set_enabled(False)
        self.tabs.setCurrentIndex(0)
        self.info.setHtml("<p>Calculando la huella…</p>")

        def work(_progress):
            st = p.stat()
            sha = virustotal.sha256_file(p)
            pkgowner.load()
            return st, sha

        run_task(work, self._loaded, lambda m: self.info.setHtml(f"<p>Error: {common.escape(m)}</p>"))
        self.code_tab.clear()
        self.script_tab.clear()
        if kind in ("elf", "other"):
            self._load_strings()
        if kind == "other":
            self.caps.show_other("No es un programa de Linux (ELF) ni un script.")
            return
        self.caps.show_loading()
        run_task(lambda _p: load_target(p, kind, interp), lambda res: self._target_loaded(p, kind, res),
                 lambda m: self.caps.show_other(f"No se pudo leer: {m.split(': ', 1)[-1]}"))

    def _show_tabs_for(self, kind: str) -> None:
        """Cada tipo de fichero, sus pestañas: un script no tiene ensamblador ni hace falta
        sacarle las cadenas, y a un fichero cualquiera no se le puede ver el código."""
        text = kind in ("script", "text")
        self.tabs.setTabVisible(self.tabs.indexOf(self.strings_tab), not text)
        self.tabs.setTabVisible(self.tabs.indexOf(self.code_tab), kind == "elf")
        self.tabs.setTabVisible(self.tabs.indexOf(self.script_tab), text)
        self.tabs.setTabVisible(self.tabs.indexOf(self.caps), kind in ("elf", "script"))
        self.tabs.setTabText(self.tabs.indexOf(self.script_tab),
                             "Código del script" if kind == "script" else "Contenido")

    def _target_loaded(self, path: Path, kind: str, res) -> None:
        if path != self.path:
            return  # el usuario ya eligió otro fichero
        if kind == "elf":
            self.caps.show_elf(path, res)
            self.code_tab.set_elf(path, res)
            return
        text, truncated, colors = res
        self.script_tab.set_text(text, truncated, self.interp if kind == "script" else None, colors)
        if kind == "script":
            self.caps.show_script(self.interp, text)

    def _loaded(self, res) -> None:
        st, sha = res
        self.sha256 = sha
        self._set_enabled(True)
        e = common.escape
        p = self.path
        pkg = pkgowner.package_of(str(p))
        desc = describe.describe(p.name, str(p))
        html = [f"<h3>{e(p.name)}</h3>",
                f"<p><b>Ruta:</b> {e(str(p))}<br>",
                f"<b>Tamaño:</b> {common.human_bytes(st.st_size)} · <b>Modificado:</b> "
                f"{dt.datetime.fromtimestamp(st.st_mtime):%d/%m/%Y %H:%M}<br>",
                f"<b>Huella SHA-256:</b> <code>{sha}</code></p>"]
        if pkg:
            html.append(f"<p style='color:{theme.SEVERITY_COLOR[Severity.INFO]}'>● Lo instaló el "
                        f"paquete «{e(pkg)}» de tu distribución.</p>")
        elif pkgowner.available():
            html.append("<p>No pertenece a ningún paquete de la distribución.</p>")
        for src, txt in desc:
            html.append(f"<p><b>{e(src)}:</b> {e(txt)}</p>")
        html.append("<p><b>Ver por dentro:</b> " + {
            "elf": "<a href='atalaya:strings'>cadenas de texto (strings)</a> · "
                   "<a href='atalaya:code'>pseudocódigo y ensamblador</a> · "
                   "<a href='atalaya:caps'>qué puede hacer</a>",
            "script": f"<a href='atalaya:script'>el código del script</a> "
                      f"({e(self.interp or 'sin intérprete')}) · "
                      "<a href='atalaya:caps'>qué puede hacer</a>",
            "text": "<a href='atalaya:script'>el contenido</a> (es un fichero de texto)",
        }.get(self.kind, "<a href='atalaya:strings'>cadenas de texto (strings)</a>") + "</p>")
        if st.st_mode & 0o4000:
            html.append(f"<p style='color:{theme.SEVERITY_COLOR[Severity.MEDIUM]}'>● Tiene el permiso SUID: se ejecuta con los "
                        "privilegios de su dueño.</p>")
        self._base_html = "".join(html)
        if virustotal.load_key():
            # Con clave, se consulta sola: solo sale la huella, nunca el fichero.
            html.append("<h3>VirusTotal: consultando…</h3>")
            self.info.setHtml("".join(html))
            self._auto = True
            self._lookup()
            return
        html.append(
            f"<h3 style='color:{theme.SEVERITY_COLOR[Severity.LOW]}'>● VirusTotal: sin comprobar</h3>"
            "<p>Para saber si algún antivirus lo detecta como virus: "
            f"<a href='https://www.virustotal.com/gui/file/{sha}'>ver el resultado en virustotal.com</a> "
            "(sin cuenta; solo se envía la huella). Si pones tu clave gratuita en <b>Ajustes</b>, el "
            "resultado sale aquí solo cada vez que analices un fichero.</p>")
        self.info.setHtml("".join(html))

    def _on_link(self, url) -> None:
        link = url.toString()
        if link.startswith("atalaya:line:"):  # «Línea N» en «Qué puede hacer» de un script
            self.tabs.setCurrentWidget(self.script_tab)
            self.script_tab.view.go_to_line(int(link.rsplit(":", 1)[1]))
            return
        target = {"atalaya:strings": self.strings_tab, "atalaya:code": self.code_tab,
                  "atalaya:script": self.script_tab, "atalaya:caps": self.caps}.get(link)
        if target is not None:
            self.tabs.setCurrentWidget(target)
        else:
            QDesktopServices.openUrl(url)

    def _load_strings(self) -> None:
        if not self.path:
            return
        p, n = self.path, self.min_len.value()
        self.str_status.setText("Extrayendo cadenas…")
        run_task(lambda _p: strings.extract_file(p, n), self._strings_loaded,
                 lambda m: self.str_status.setText(f"Error: {m}"))

    def _strings_loaded(self, res) -> None:
        rows, truncated = res
        self.str_model.set_rows(rows)
        tagged = sum(1 for r in rows if r.tag)
        msg = f"{len(rows)} cadenas, {tagged} interesantes."
        self.tabs.setTabText(self.tabs.indexOf(self.strings_tab),
                             f"Cadenas de texto (strings) · {len(rows)}")
        if truncated:
            msg += f" (Solo se han leído los primeros {strings.MAX_BYTES // 1048576} MB.)"
        self.str_status.setText(msg)

    def _toggle_tagged(self, on: bool) -> None:
        self.str_proxy.only_tagged = on
        self.str_proxy.invalidateFilter()

    # --- VirusTotal ------------------------------------------------------------------------
    def _need_key(self, sha: str = "") -> bool:
        """True si hay clave. Si no, ofrece ver la huella en la web (sin clave) o ponerla."""
        if virustotal.load_key():
            return True
        box = QMessageBox(self)
        box.setWindowTitle("VirusTotal")
        box.setIcon(QMessageBox.Question)
        box.setText("Sin clave de VirusTotal, Atalaya puede abrir el informe en tu navegador: "
                    "solo se envía la huella (SHA-256), igual que con la clave.")
        box.setInformativeText(
            "Con una clave gratuita propia el resultado sale aquí mismo:\n"
            "1. Crea una cuenta en virustotal.com\n"
            "2. En tu perfil, copia la «API key»\n"
            "3. Pégala en Ajustes de Atalaya")
        web = box.addButton("Abrir en el navegador", QMessageBox.AcceptRole)
        cfg = box.addButton("Poner mi clave…", QMessageBox.ActionRole)
        box.addButton(QMessageBox.Cancel)
        box.setDefaultButton(web)
        box.exec()
        if box.clickedButton() is web:
            QDesktopServices.openUrl(QUrl(f"https://www.virustotal.com/gui/file/{sha}" if sha else
                                          "https://www.virustotal.com/gui/home/upload"))
        elif box.clickedButton() is cfg:
            self.main.open_settings()
            return bool(virustotal.load_key())
        return False

    def _lookup(self, sha: str | bool = "") -> None:
        sha = sha if isinstance(sha, str) and sha else self.sha256
        if not sha or not self._need_key(sha):
            return
        self.vt_lookup.setEnabled(False)
        target = self.info if sha == self.sha256 else None
        if target:
            target.setHtml(getattr(self, "_base_html", "") + "<h3>VirusTotal: consultando…</h3>")
        run_task(lambda _p: virustotal.lookup(sha), self._show_report, self._vt_error)

    def _vt_error(self, msg: str) -> None:
        self.vt_lookup.setEnabled(bool(self.sha256))
        text = msg.split(": ", 1)[-1]
        if getattr(self, "_auto", False):
            self._auto = False
            self.info.setHtml(getattr(self, "_base_html", "") +
                              f"<h3 style='color:{theme.SEVERITY_COLOR[Severity.LOW]}'>● VirusTotal: no "
                              f"se pudo consultar</h3><p>{common.escape(text)} Puedes reintentarlo "
                              "con el botón de abajo.</p>")
            return
        QMessageBox.warning(self, "VirusTotal", text)

    def _show_report(self, r: virustotal.Report) -> None:
        self.vt_lookup.setEnabled(bool(self.sha256))
        if getattr(self, "_auto", False) and r.sha256 != self.sha256:
            return  # resultado automático de un fichero anterior
        if not getattr(self, "_auto", False):
            self.tabs.setCurrentIndex(0)
        self._auto = False
        e = common.escape
        base = getattr(self, "_base_html", "") if r.sha256 == self.sha256 else \
            f"<h3>Huella {e(r.sha256)}</h3>"
        if not r.found:
            html = (f"<h3 style='color:{theme.SEVERITY_COLOR[Severity.LOW]}'>● VirusTotal no conoce "
                    "este fichero</h3><p>Nadie lo ha subido nunca. No significa que sea malo: los "
                    "ficheros personales o recién compilados casi nunca están. Si sospechas de él, "
                    "puedes subirlo para que lo analicen.</p>")
        else:
            if r.malicious >= 3:
                sev, verdict = Severity.HIGH, "varios antivirus lo detectan como malware"
            elif r.malicious or r.suspicious:
                sev, verdict = Severity.MEDIUM, "algún antivirus lo marca (puede ser un falso positivo)"
            else:
                sev, verdict = Severity.INFO, "ningún antivirus lo detecta (limpio)"
            color = theme.SEVERITY_COLOR[sev]
            when = dt.datetime.fromtimestamp(r.last_analysis).strftime("%d/%m/%Y") if r.last_analysis else "?"
            html = (f"<h3 style='color:{color}'>● VirusTotal: {verdict}</h3>"
                    f"<p><b>{r.malicious}</b> de {r.total} motores lo marcan como malicioso y "
                    f"<b>{r.suspicious}</b> como sospechoso (último análisis: {when}).</p>")
            if r.label:
                html += f"<p><b>Clasificación:</b> {e(r.label)}</p>"
            if r.detections:
                html += "<p><b>Detecciones:</b><br>" + "<br>".join(
                    f"{e(eng)}: {e(res)}" for eng, res in r.detections[:25]) + "</p>"
            if r.names:
                html += "<p><b>Nombres con los que se ha visto:</b> " + e(", ".join(r.names)) + "</p>"
        html += f"<p><a href='{r.url}'>Ver el informe completo en virustotal.com</a></p>"
        self.info.setHtml(base + "<hr>" + html)

    def _upload(self) -> None:
        if not self.path or not self._need_key():
            return
        res = QMessageBox.warning(
            self, "Subir a VirusTotal",
            f"Vas a enviar «{self.path.name}» a VirusTotal.\n\n"
            "• El fichero quedará disponible para los clientes de pago de VirusTotal y para "
            "las empresas de antivirus.\n"
            "• NO subas documentos personales, contraseñas, claves ni nada privado.\n\n"
            "Si solo quieres saber si es conocido, usa «Consultar» (solo envía la huella).\n\n"
            "¿Subirlo?", QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel)
        if res != QMessageBox.Yes:
            return
        path = self.path
        self.vt_upload.setEnabled(False)
        self.info.append("<p>Subiendo el fichero… (puede tardar)</p>")

        def done(analysis_id: str) -> None:
            self.vt_upload.setEnabled(True)
            self.info.append("<p>Subido. VirusTotal tarda unos minutos en analizarlo: pulsa "
                             "«Consultar en VirusTotal» dentro de un rato.</p>")

        def failed(msg: str) -> None:
            self.vt_upload.setEnabled(True)
            QMessageBox.warning(self, "VirusTotal", msg.split(": ", 1)[-1])

        run_task(lambda _p: virustotal.upload(path), done, failed)


class Separator(QFrame):
    def __init__(self):
        super().__init__()
        self.setFrameShape(QFrame.HLine)
