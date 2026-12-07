"""Página de autoarranque (como Autoruns): todo lo que se ejecuta solo."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QMenu, QMessageBox

from ..services import autoruns, control, describe, trust
from ..services.findings import worst
from . import common, theme
from .list_page import ListPage, copy_text, search_web
from .workers import run_task


class AutorunsPage(ListPage):
    TITLE = "Autoarranque"
    HELP = ("Todo lo que se pone en marcha solo: al encender el equipo, al iniciar sesión, al "
            "abrir una terminal o a horas programadas. Es donde el malware se instala para "
            "sobrevivir a un reinicio. Por defecto se ocultan los servicios oficiales de tu "
            "distribución.")
    COLUMNS = ["Estado", "Nombre", "Qué es", "Qué ejecuta", "Dónde está definido"]

    def __init__(self, main):
        super().__init__(main)
        self.scan: autoruns.Scan | None = None

    def obj_identity(self, obj):
        return obj.key

    def refresh(self, quiet: bool = False) -> None:
        if self.loading:
            return
        self.loading = True
        self.refresh_btn.setEnabled(False)
        self.status.setText("Revisando el autoarranque…")
        run_task(lambda progress: autoruns.scan_all(progress), self._fill, self._failed,
                 lambda step: self.status.setText(f"Revisando: {step}…"))

    def _failed(self, msg: str) -> None:
        self.loading = False
        self.refresh_btn.setEnabled(True)
        self.status.setText(f"Falló la revisión: {msg}")

    def _fill(self, scan: autoruns.Scan) -> None:
        self.loading = False
        self.loaded_once = True
        self.refresh_btn.setEnabled(True)
        self.scan = scan
        ident = self.remember_selection()
        scroll = self.view.verticalScrollBar().value()
        self.view.setUpdatesEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        groups: dict[str, list[autoruns.AutorunEntry]] = {}
        for e in scan.entries:
            groups.setdefault(e.category, []).append(e)
        for category in sorted(groups):
            entries = groups[category]
            sev = worst([f for e in entries for f in e.flags])
            head = [common.text_item(category)]
            head += [common.text_item("") for _ in self.COLUMNS[1:]]
            # La gravedad solo para ordenar: text_item con sort numérico la alinearía a la
            # derecha, y como la cabecera ocupa toda la fila el nombre quedaba fuera de vista.
            head[0].setData(int(sev), common.SEV_ROLE)
            head[0].setData(category, common.GROUP_ROLE)
            font = head[0].font()
            font.setBold(True)
            head[0].setFont(font)
            if sev:  # sin gravedad, el color de texto del tema (un pincel vacío sale negro)
                head[0].setForeground(theme.severity_qcolor(sev))
            for e in sorted(entries, key=lambda e: (-e.severity, e.name.lower())):
                head[0].appendRow(self._row(e))
            self.model.appendRow(head)
        self.after_filter()
        self.resize_columns()
        self.view.setColumnWidth(0, max(self.view.columnWidth(0), 260))
        self.restore_selection(ident)
        self.view.verticalScrollBar().setValue(scroll)
        self.view.setUpdatesEnabled(True)  # se pinta una vez, ya con los grupos cerrados

    def after_filter(self) -> None:
        super().after_filter()
        root = QModelIndex()
        for r in range(self.proxy.rowCount(root)):  # las cabeceras de grupo ocupan toda la fila
            self.view.setFirstColumnSpanned(r, root, True)
            # Recuento de lo que se ve, no del total: con los filtros, «(29)» sobre dos filas
            # visibles no se entiende.
            idx = self.proxy.index(r, 0, root)
            src = self.model.itemFromIndex(self.proxy.mapToSource(idx))
            shown, total = self.proxy.rowCount(idx), src.rowCount()
            count = f"{shown}" if shown == total else f"{shown} de {total}"
            src.setText(f"{src.data(common.GROUP_ROLE)} · {count}")
        if self.scan and self.scan.denied:
            self.status.setText(self.status.text() + f" · {len(self.scan.denied)} sitios sin "
                                "permiso de lectura (desbloquea el modo administrador para verlos)")

    def _row(self, e: autoruns.AutorunEntry):
        name = e.name + (" ★" if trust.is_trusted(e.key) else "")
        if not e.enabled:
            name += " (no activado)"
        items = [
            common.severity_item(e.severity),
            common.text_item(name),
            common.text_item(e.summary(), e.summary()),
            common.text_item(e.command, e.command),
            common.text_item(e.location, e.location),
        ]
        items[0].setData(e, common.DATA_ROLE)
        common.tint_row(items, e.severity)
        return items

    def detail_html(self, e: autoruns.AutorunEntry) -> str:
        esc = common.escape
        html = [f"<h3>{esc(e.name)} <span style='color:{theme.MUTED}'>· {esc(e.category)}</span></h3>"]
        if e.category.startswith("Módulos del kernel"):
            desc = [("Módulo", describe.kernel_module(e.name))] if describe.kernel_module(e.name) else []
        else:
            desc = describe.describe(e.name, e.executable, e.description)
        if desc:
            html.append("<p><b>¿Qué es?</b></p>" + "".join(
                f"<p style='margin-left:12px'>{esc(txt)} <span style='color:{theme.MUTED}'>"
                f"({esc(src)})</span></p>" for src, txt in desc))
        else:
            html.append("<p><b>¿Qué es?</b> Atalaya no tiene descripción. "
                        "<a href='atalaya:/web?x'>Buscar en internet</a></p>")
        html.append("<p><b>Avisos:</b></p>" + common.flags_html(e.flags))
        origin = ("Instalado por un paquete oficial de la distribución."
                  if e.verified else "No viene de un paquete de la distribución (lo añadió el "
                  "usuario, un programa o el administrador).")
        html.append(f"<p><b>Origen:</b> {origin}</p>")
        html.append(f"<p><b>Qué ejecuta:</b> <code>{esc(e.command or '-')}</code></p>")
        html.append(f"<p><b>Definido en:</b> {esc(e.location or '-')}</p>")
        if control.systemd_scope(e.category) or e.category.startswith("Autostart"):
            html.append(f"<p style='color:{theme.MUTED}'>Para detenerlo o que no arranque más: "
                        "clic derecho en la fila. Equivale a: " + esc(_how_to_disable(e)) + "</p>")
        else:
            html.append(f"<p style='color:{theme.MUTED}'>Para desactivarlo: "
                        + esc(_how_to_disable(e)) + "</p>")
        return "".join(html)

    def on_link(self, action: str, arg: str) -> None:
        e = self.current_obj()
        if action == "web" and e is not None:
            search_web(e.name)

    def menu_actions(self, menu: QMenu, e: autoruns.AutorunEntry) -> None:
        if e.location.startswith("/"):
            menu.addAction("Abrir el fichero que lo define", lambda: common.open_file(e.location))
            menu.addAction("Abrir su carpeta", lambda: common.open_folder(e.location, self))
        exe = e.executable
        if exe:
            menu.addAction("Analizar el ejecutable (VirusTotal / cadenas)",
                           lambda: self.main.analyze_file(exe))
        menu.addAction("Buscar en internet qué es", lambda: search_web(e.name))
        menu.addAction("Copiar lo que ejecuta", lambda: copy_text(e.command))
        scope = control.systemd_scope(e.category)
        if scope:
            menu.addSeparator()
            menu.addAction("Detener ahora", lambda: self._systemd(e, scope, "stop"))
            menu.addAction("No arrancar más", lambda: self._systemd(e, scope, "disable"))
            menu.addAction("Detener y no arrancar más", lambda: self._systemd(e, scope, "disable-now"))
            menu.addAction("Volver a activar al arrancar", lambda: self._systemd(e, scope, "enable"))
        elif e.category.startswith("Autostart") and e.location.endswith(".desktop"):
            menu.addSeparator()
            if e.enabled:
                menu.addAction("No arrancar más al iniciar sesión", lambda: self._xdg(e, False))
            else:
                menu.addAction("Volver a arrancar al iniciar sesión", lambda: self._xdg(e, True))

    # --- acciones que cambian el sistema (siempre con confirmación) -------------------
    def _confirm(self, question: str, e: autoruns.AutorunEntry) -> bool:
        warn = ""
        if e.verified:
            warn = ("\n\nEs un elemento oficial de tu distribución: si no sabes para qué sirve, "
                    "mejor no lo toques. Se puede deshacer con «Volver a activar».")
        return QMessageBox.question(self, "Atalaya", question + warn) == QMessageBox.Yes

    def _systemd(self, e: autoruns.AutorunEntry, scope: str, verb: str) -> None:
        text = {"stop": f"¿Detener «{e.name}» ahora?\n\nVolverá a arrancar en el próximo inicio "
                        "si sigue activado.",
                "disable": f"¿Hacer que «{e.name}» no arranque más solo?\n\nSi está en marcha, "
                           "sigue hasta que lo detengas o reinicies.",
                "disable-now": f"¿Detener «{e.name}» y hacer que no arranque más solo?",
                "enable": f"¿Volver a activar «{e.name}» para que arranque solo?"}[verb]
        if scope != "user":
            text += "\n\nEs del sistema: se te pedirá la contraseña de administrador."
        if verb != "enable" and not self._confirm(text, e):
            return
        if verb == "enable" and QMessageBox.question(self, "Atalaya", text) != QMessageBox.Yes:
            return
        self._run(lambda _p: control.systemd(e.name, scope, verb))

    def _xdg(self, e: autoruns.AutorunEntry, enabled: bool) -> None:
        if not enabled and not self._confirm(
                f"¿Hacer que «{e.name}» no se abra más al iniciar sesión?", e):
            return
        self._run(lambda _p: control.xdg_set_enabled(e.location, enabled))

    def _run(self, work) -> None:
        self.status.setText("Aplicando el cambio…")

        def done(res: control.Result) -> None:
            if res.ok:
                QMessageBox.information(self, "Atalaya", res.message)
            else:
                QMessageBox.warning(self, "Atalaya", f"No se pudo hacer:\n\n{res.message}")
            self.refresh()

        run_task(work, done, lambda msg: QMessageBox.warning(self, "Atalaya", msg))


def _how_to_disable(e: autoruns.AutorunEntry) -> str:
    c = e.category
    if c.startswith("systemd (usuario"):
        return f"systemctl --user disable --now {e.name}"
    if c.startswith("systemd"):
        return f"sudo systemctl disable --now {e.name}"
    if c.startswith("Autostart"):
        return "Preferencias del sistema → Arranque automático, o borra el .desktop de ~/.config/autostart."
    if c.startswith("cron"):
        return "crontab -e (los tuyos) o edita el fichero indicado como root."
    if c == "Inicio de la shell":
        return "edita el fichero y borra la línea marcada."
    if c.startswith("Módulos del kernel (al arrancar)"):
        return "borra la línea del fichero .conf indicado."
    if c.startswith("Módulos"):
        return f"sudo modprobe -r {e.name} (y añádelo a la lista negra si vuelve)."
    return "edita o borra el fichero indicado (como root si está en /etc)."
