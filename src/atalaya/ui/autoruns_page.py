"""Página de autoarranque (como Autoruns): todo lo que se ejecuta solo."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import QMenu

from ..services import autoruns, describe, trust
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
        self.model.removeRows(0, self.model.rowCount())
        groups: dict[str, list[autoruns.AutorunEntry]] = {}
        for e in scan.entries:
            groups.setdefault(e.category, []).append(e)
        for category in sorted(groups):
            entries = groups[category]
            sev = worst([f for e in entries for f in e.flags])
            head = [common.text_item(f"{category} ({len(entries)})", sort=int(sev))]
            head += [common.text_item("") for _ in self.COLUMNS[1:]]
            head[0].setForeground(theme.severity_qcolor(sev) if sev else head[0].foreground())
            for e in sorted(entries, key=lambda e: (-e.severity, e.name.lower())):
                head[0].appendRow(self._row(e))
            self.model.appendRow(head)
        self.after_filter()
        self.resize_columns()
        self.view.setColumnWidth(0, max(self.view.columnWidth(0), 260))
        self.restore_selection(ident)

    def after_filter(self) -> None:
        super().after_filter()
        root = QModelIndex()
        for r in range(self.proxy.rowCount(root)):  # las cabeceras de grupo ocupan toda la fila
            self.view.setFirstColumnSpanned(r, root, True)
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
        html.append(f"<p style='color:{theme.MUTED}'>Atalaya no modifica nada. Para desactivarlo: "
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
