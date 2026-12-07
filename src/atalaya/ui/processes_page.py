"""Página de procesos (como Process Explorer)."""

from __future__ import annotations

import datetime as dt
import getpass
import signal

import psutil
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QMenu, QMessageBox, QProgressBar

from ..services import control, privileged, processes, trust
from ..services.findings import Severity
from . import common, theme
from .list_page import ListPage, copy_text, search_web
from .workers import run_task


class ProcessesPage(ListPage):
    TITLE = "Procesos"
    HELP = ("Todos los programas que se están ejecutando ahora mismo, colgados de quien los "
            "lanzó. Los que instaló tu distribución y no tienen nada raro están ocultos: "
            "desmarca «Ocultar lo legítimo conocido» para verlos todos.")
    COLUMNS = ["Estado", "Proceso", "PID", "Usuario", "CPU %", "Memoria", "VRAM", "Qué es", "Ejecutable"]
    AUTO_REFRESH_MS = 3000

    def __init__(self, main):
        super().__init__(main)
        self.tree_mode = QCheckBox("Árbol")
        self.tree_mode.setChecked(True)
        self.tree_mode.setToolTip("Muestra cada proceso debajo del que lo lanzó.")
        self.tree_mode.toggled.connect(lambda _on: self.refresh())
        bar = self.layout().itemAt(1).layout()
        bar.insertWidget(3, self.tree_mode)
        self.mine = QCheckBox("Solo mis procesos")
        self.mine.setToolTip(f"Solo los procesos del usuario «{getpass.getuser()}» (como «u» en htop).")
        me = getpass.getuser()
        self.mine.toggled.connect(lambda on: self._set_predicate((lambda p: p.user == me) if on else None))
        bar.insertWidget(4, self.mine)
        self._last: list[processes.ProcInfo] = []
        # El triángulo del árbol va en «Proceso», no en «Estado».
        self.view.setTreePosition(1)

        # Medidores al estilo htop/btop: CPU y memoria de todo el equipo.
        meters = QHBoxLayout()
        self.cpu_bar, self.mem_bar = QProgressBar(), QProgressBar()
        for label, bar_w, tip in (("CPU", self.cpu_bar, "Uso total del procesador."),
                                  ("Memoria", self.mem_bar, "Memoria RAM en uso.")):
            lab = QLabel(label)
            lab.setObjectName("Muted")
            bar_w.setRange(0, 100)
            bar_w.setToolTip(tip)
            bar_w.setFormat("%p %")
            meters.addWidget(lab)
            meters.addWidget(bar_w, 1)
        self.load_label = QLabel("")
        self.load_label.setObjectName("Muted")
        self.load_label.setToolTip("Carga media en 1, 5 y 15 minutos (como en htop).")
        meters.addWidget(self.load_label)
        self.layout().insertLayout(2, meters)
        psutil.cpu_percent(None)  # la primera lectura siempre da 0
        # Supr cierra el proceso seleccionado (con confirmación), como en el Monitor del sistema.
        close = QShortcut(QKeySequence.Delete, self.view)
        close.activated.connect(lambda: (p := self.current_obj()) is not None and not p.kernel_thread
                                and self._signal(p, signal.SIGTERM))

    def _set_predicate(self, fn) -> None:
        self.proxy.predicate = fn
        self.proxy.invalidateFilter()
        self.after_filter()

    def _update_meters(self) -> None:
        vm = psutil.virtual_memory()
        self.cpu_bar.setValue(round(psutil.cpu_percent(None)))
        self.mem_bar.setValue(round(vm.percent))
        self.mem_bar.setFormat(f"{common.human_bytes(vm.total - vm.available)} de "
                               f"{common.human_bytes(vm.total)}")
        la = psutil.getloadavg()
        self.load_label.setText(f"Carga {la[0]:.2f} {la[1]:.2f} {la[2]:.2f} · "
                                f"{len(self._last)} procesos")

    def obj_identity(self, obj):
        return obj.pid

    def refresh(self, quiet: bool = False) -> None:
        if self.loading:
            return
        self.loading = True
        if not quiet:
            self.status.setText("Leyendo procesos…")
        run_task(lambda _p: processes.snapshot(), self._fill, self._failed)

    def _failed(self, msg: str) -> None:
        self.loading = False
        self.status.setText(f"No se pudieron leer los procesos: {msg}")

    def _fill(self, procs: list[processes.ProcInfo]) -> None:
        self.loading = False
        self.loaded_once = True
        self._last = procs
        self._update_meters()
        ident = self.remember_selection()
        scroll = self.view.verticalScrollBar().value()
        self.view.setUpdatesEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        rows = {}
        for p in procs:
            rows[p.pid] = self._row(p)
        by_pid = {p.pid: p for p in procs}
        tree = self.tree_mode.isChecked()
        for p in procs:
            parent_row = rows.get(p.ppid) if tree and p.ppid in by_pid and p.ppid != p.pid else None
            (parent_row[0] if parent_row else self.model).appendRow(rows[p.pid])
        self.after_filter()
        if not self.view.header().sectionSize(1) or not getattr(self, "_sized", False):
            self.resize_columns()
            self._sized = True
        self.restore_selection(ident)
        self.view.verticalScrollBar().setValue(scroll)
        # Todo lo anterior con el repintado parado: la lista se ve una sola vez, ya
        # con las ramas cerradas, la selección y el scroll en su sitio.
        self.view.setUpdatesEnabled(True)

    def _row(self, p: processes.ProcInfo):
        sev = p.severity
        name = p.name + (" ★" if trust.is_trusted(p.key) else "")
        items = [
            common.severity_item(sev),
            common.text_item(name, p.cmdline or p.name),
            common.text_item(str(p.pid), sort=p.pid),
            common.text_item(p.user),
            common.text_item(f"{p.cpu:.1f}", sort=p.cpu),
            common.text_item(common.human_bytes(p.rss), sort=p.rss),
            common.text_item(common.human_bytes(p.vram) if p.vram else "",
                             "Memoria de la tarjeta gráfica que usa este proceso.", sort=p.vram),
            common.text_item(p.description or ("Hilo del kernel" if p.kernel_thread else ""),
                             p.description),
            common.text_item(p.exe or ("(kernel)" if p.kernel_thread else "(sin permiso para verlo)"),
                             p.exe),
        ]
        items[0].setData(p, common.DATA_ROLE)
        common.tint_row(items, sev)
        return items

    # --- detalle -------------------------------------------------------------------
    def detail_html(self, p: processes.ProcInfo) -> str:
        e = common.escape
        started = dt.datetime.fromtimestamp(p.started).strftime("%d/%m/%Y %H:%M:%S") if p.started else "?"
        parts = [f"<h3>{e(p.name)} <span style='color:{theme.MUTED}'>(PID {p.pid})</span></h3>"]
        parts.append(f"<p><b>¿Qué es?</b> {e(p.description) if p.description else 'Atalaya no lo conoce. '}"
                     f" <a href='atalaya:/web?{p.pid}'>Buscar en internet</a> · "
                     f"<a href='atalaya:/details?{p.pid}'>Más detalles</a></p>")
        parts.append("<p><b>Avisos:</b></p>" + common.flags_html(p.flags))
        origin = "Instalado por un paquete de la distribución." if p.verified else (
            "No lo instaló ningún paquete de la distribución." if p.exe and not p.kernel_thread else "")
        if p.exe_from_cmdline and not privileged.has_root():
            origin += (" <i>(Sin root no se puede leer el ejecutable real de este proceso; la ruta "
                       "sale de su línea de órdenes, que un programa puede falsear.)</i>")
        parts.append(f"<p><b>Ejecutable:</b> {e(p.exe or '-')}<br>{origin}</p>")
        parts.append(f"<p><b>Orden completa:</b> <code>{e(p.cmdline or '-')}</code></p>")
        parts.append(f"<p><b>Usuario:</b> {e(p.user)} · <b>Iniciado:</b> {started} · "
                     f"<b>Estado:</b> {e(p.status)}</p>")
        mem = f"<b>Memoria:</b> {common.human_bytes(p.rss)}"
        if p.vram:
            mem += f" · <b>Memoria de vídeo (VRAM):</b> {common.human_bytes(p.vram)}"
        parts.append(f"<p>{mem}</p>")
        return "".join(parts)

    def on_link(self, action: str, arg: str) -> None:
        p = self._by_pid(int(arg)) if arg.isdigit() else None
        if p is None:
            return
        if action == "web":
            search_web(p.name)
        elif action == "details":
            self._show_details(p)

    def _by_pid(self, pid: int):
        return next((p for p in self._last if p.pid == pid), None)

    def _show_details(self, p: processes.ProcInfo) -> None:
        def work(_progress):
            return processes.details(p.pid)

        def done(d: dict) -> None:
            e = common.escape
            libs = d.get("libraries", [])
            suspicious_libs = [x for x in libs if x.startswith(("/tmp/", "/dev/shm/", "/var/tmp/"))
                               or "(deleted)" in x]
            html = [self.detail_html(p), "<hr>"]
            html.append(f"<p><b>Paquete:</b> {e(str(d.get('owner_package') or 'ninguno'))}</p>")
            for src, txt in d.get("description", []):
                html.append(f"<p><b>{e(src)}:</b> {e(txt)}</p>")
            html.append(f"<p><b>Carpeta de trabajo:</b> {e(str(d.get('cwd') or '-'))}</p>")
            conns = d.get("connections", [])
            if conns:
                html.append("<p><b>Conexiones de red:</b><br>" + "<br>".join(
                    e(f"{la.ip}:{la.port} → {ra.ip + ':' + str(ra.port) if ra else '(escuchando)'} {st}")
                    for la, ra, st in conns[:30]) + "</p>")
            if suspicious_libs:
                html.append(f"<p style='color:{theme.SEVERITY_COLOR[Severity.HIGH]}'><b>Librerías cargadas desde sitios raros:</b><br>"
                            + "<br>".join(e(x) for x in suspicious_libs) + "</p>")
            files = d.get("open_files", [])
            if files:
                html.append(f"<p><b>Ficheros abiertos ({len(files)}):</b><br>"
                            + "<br>".join(e(x) for x in files[:40]) + "</p>")
            html.append(f"<p><b>Librerías cargadas:</b> {len(libs)}</p>")
            env = d.get("environ") or {}
            if env:
                html.append("<p><b>Variables de entorno:</b> " + str(len(env)) + "</p>")
            if self.current_obj() is p:
                self.detail.setHtml("".join(html))

        def failed(msg: str) -> None:
            self.detail.append(f"<p style='color:{theme.SEVERITY_COLOR[Severity.HIGH]}'>No se pudieron leer los detalles: "
                               f"{common.escape(msg)} (¿proceso de otro usuario? Necesita root).</p>")

        run_task(work, done, failed)

    # --- menú ------------------------------------------------------------------------
    def menu_actions(self, menu: QMenu, p: processes.ProcInfo) -> None:
        exe = p.exe.removesuffix(" (deleted)")
        menu.addAction("Más detalles", lambda: self._show_details(p))
        menu.addAction("Buscar en internet qué es", lambda: search_web(p.name))
        if exe and not exe.startswith("/memfd:"):
            menu.addAction("Analizar el ejecutable (VirusTotal / cadenas)",
                           lambda: self.main.analyze_file(exe))
            menu.addAction("Abrir su carpeta", lambda: common.open_folder(exe, self))
        menu.addAction("Copiar la orden completa", lambda: copy_text(p.cmdline or p.name))
        if p.kernel_thread:
            return
        menu.addSeparator()
        menu.addAction("Pausar", lambda: self._signal(p, signal.SIGSTOP, ask=False))
        menu.addAction("Reanudar", lambda: self._signal(p, signal.SIGCONT, ask=False))
        menu.addAction("Cerrar\tSupr", lambda: self._signal(p, signal.SIGTERM))
        menu.addAction("Forzar el cierre (si no responde)", lambda: self._signal(p, signal.SIGKILL))

    def _signal(self, p: processes.ProcInfo, sig: signal.Signals, ask: bool = True) -> None:
        if ask:
            verb = "forzar el cierre de" if sig == signal.SIGKILL else "cerrar"
            res = QMessageBox.question(
                self, "Atalaya",
                f"¿Seguro que quieres {verb} «{p.name}» (PID {p.pid})?\n\n"
                "Si es un proceso del sistema, el equipo puede dejar de funcionar bien. Si es "
                "malware, puede volver a arrancar: revisa también el Autoarranque.")
            if res != QMessageBox.Yes:
                return
        try:
            processes.send(p.pid, sig)
        except PermissionError:
            res = QMessageBox.question(
                self, "Atalaya",
                f"«{p.name}» es de otro usuario ({p.user}). Para hacerlo hace falta la "
                "contraseña de administrador.\n\n¿Pedirla ahora?")
            if res == QMessageBox.Yes:
                def done(r: control.Result) -> None:
                    if not r.ok:
                        QMessageBox.warning(self, "Atalaya", r.message)
                    self.refresh(quiet=True)
                run_task(lambda _p: control.signal_as_admin(p.pid, int(sig)), done,
                         lambda msg: QMessageBox.warning(self, "Atalaya", msg))
            return
        except ProcessLookupError:
            QMessageBox.information(self, "Atalaya", "El proceso ya no existe.")
        self.refresh(quiet=True)

    def on_activate(self, p) -> None:
        if p is not None:
            self._show_details(p)

    def counts(self) -> dict[Severity, int]:
        out: dict[Severity, int] = {}
        for p in self._last:
            if not p.hideable:
                out[p.severity] = out.get(p.severity, 0) + 1
        return out
