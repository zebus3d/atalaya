"""Página de red (como TCPView): quién habla con quién."""

from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import (QBrush, QColor, QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap,
                           QTransform)
from PySide6.QtWidgets import QApplication, QCheckBox, QLineEdit, QMenu

from ..services import describe, network, ports
from ..services.findings import Severity
from . import common, theme
from .list_page import ListPage, copy_text, search_web
from .workers import run_task

STATUS_ES = {
    "ESTABLISHED": "Conectada", "LISTEN": "Escuchando", "TIME_WAIT": "Cerrándose",
    "CLOSE_WAIT": "Cerrándose", "SYN_SENT": "Conectando", "SYN_RECV": "Conectando",
    "FIN_WAIT1": "Cerrándose", "FIN_WAIT2": "Cerrándose", "LAST_ACK": "Cerrándose",
    "CLOSING": "Cerrándose", "CLOSE": "Cerrada", "": "",
}

# Un dibujo de líneas al lado del estado, en el color del texto, para ver de un vistazo qué
# hace cada fila: oreja (escucha), enchufe metido en su base (conectada), reloj de arena
# (conectando) y enchufe fuera de la base (cerrándose).
STATUS_ICON = {
    "Escuchando": ("ear", "Escuchando: espera a que otros se conecten a él."),
    "Conectada": ("plug", "Conectada: hay una conexión abierta con otro equipo."),
    "Conectando": ("hourglass", "Conectando: intentando abrir la conexión."),
    "Cerrándose": ("unplugged", "Cerrándose: la conexión ya terminó y se está despidiendo."),
    "Cerrada": ("unplugged", "Cerrada."),
}
_ICONS: dict[tuple[str, str], QIcon] = {}


def _shape(kind: str) -> QPainterPath:
    """Trazos en una caja de 32×32."""
    path = QPainterPath()
    if kind == "ear":
        path.moveTo(9, 13)
        path.cubicTo(9, 5, 23, 4, 24, 13)
        path.cubicTo(25, 19, 19, 20, 18, 25)
        path.cubicTo(17, 29, 11, 29, 10, 25)
        path.moveTo(14, 15)
        path.cubicTo(14, 10, 20, 10, 19.5, 14)
        path.cubicTo(19, 17, 16, 17, 16.5, 20)
        path = QTransform().scale(1.3, 1).map(path)  # más ancha: estrecha pesaba menos que las demás
    elif kind in ("plug", "unplugged"):
        return _plug(kind == "plug")
    elif kind == "hourglass":
        path.moveTo(9, 4); path.lineTo(23, 4)
        path.moveTo(9, 28); path.lineTo(23, 28)
        path.moveTo(11, 4); path.lineTo(11, 9); path.lineTo(16, 16); path.lineTo(11, 23); path.lineTo(11, 28)
        path.moveTo(21, 4); path.lineTo(21, 9); path.lineTo(16, 16); path.lineTo(21, 23); path.lineTo(21, 28)
    return path


def _plug(connected: bool) -> QPainterPath:
    """Base (con su cable, a la izquierda) y clavija (a la derecha), girados 45°. Conectada,
    la clavija entra en la base, que es más alta, y se ve el escalón; sin conectar, se
    separan y asoman las dos patillas."""
    path = QPainterPath()
    gap = 0.0 if connected else 3.2
    bx = 14 - gap                                    # cara de la base
    path.moveTo(bx, 7.5)
    path.lineTo(bx - 4, 7.5)
    path.cubicTo(bx - 9, 7.5, bx - 9, 24.5, bx - 4, 24.5)
    path.lineTo(bx, 24.5)
    path.closeSubpath()
    path.moveTo(bx - 8, 16); path.lineTo(bx - 13, 16)
    cx = 14 + (0.0 if connected else gap + 4)        # cara de la clavija
    if not connected:
        path.moveTo(cx, 12.5); path.lineTo(cx - 4.5, 12.5)
        path.moveTo(cx, 19.5); path.lineTo(cx - 4.5, 19.5)
    path.moveTo(cx, 11)
    path.lineTo(cx + 4.5, 11)
    path.lineTo(cx + 7.5, 14)
    path.lineTo(cx + 7.5, 18)
    path.lineTo(cx + 4.5, 21)
    path.lineTo(cx, 21)
    path.closeSubpath()
    path.moveTo(cx + 7.5, 16); path.lineTo(cx + 12.5, 16)
    # Centrado y llenando la caja (dejando sitio al grosor del trazo): a 20 px no sobra nada.
    turned = QTransform().rotate(-45).map(path)
    box = turned.boundingRect()
    c = box.center()
    k = 27.0 / max(box.width(), box.height())
    return QTransform().translate(16, 16).scale(k, k).translate(-c.x(), -c.y()).map(turned)


def _fit(path: QPainterPath, size: float = 26.0) -> QPainterPath:
    """Centra el dibujo en la caja de 32 y lo escala para que su lado mayor mida `size`:
    así todos los iconos se ven del mismo tamaño (la oreja es estrecha y se quedaba pequeña)."""
    box = path.boundingRect()
    k = size / max(box.width(), box.height())
    return QTransform().translate(16, 16).scale(k, k).translate(-box.center().x(), -box.center().y()).map(path)


def status_icon(kind: str) -> QIcon:
    """El icono de ese estado; vacío = hueco transparente, para que las filas queden alineadas."""
    color = QApplication.palette().color(QPalette.Text)
    key = (kind, color.name())
    if key not in _ICONS:
        pix = QPixmap(64, 64)
        pix.fill(Qt.transparent)
        if kind:
            painter = QPainter(pix)
            painter.setRenderHint(QPainter.Antialiasing)
            painter.scale(2, 2)
            painter.setPen(QPen(color, 2.4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            painter.drawPath(_fit(_shape(kind)))
            painter.end()
        _ICONS[key] = QIcon(pix)
    return _ICONS[key]


class NetworkPage(ListPage):
    TITLE = "Red"
    HELP = ("Cada conexión abierta y cada programa que espera conexiones. En verde, las que "
            "acaban de aparecer. «Escuchando en todas las interfaces» quiere decir que otros "
            "equipos de tu red pueden conectarse a ese programa.")
    COLUMNS = ["Estado / Riesgo", "Programa", "PID", "Protocolo", "Dirección local", "Dirección remota",
               "Conexión", "Nombre remoto"]
    AUTO_REFRESH_MS = 2000
    HEADER_TIPS = {0: "El dibujo es el estado de la conexión: oreja = escuchando, enchufe metido =\n"
                      "conectada, reloj = conectando, enchufe fuera = cerrándose.\n"
                      "El punto es el riesgo: si hay algo raro. Casi todo sale «OK»; lo que importa\n"
                      "es lo que salga como Revisar, Sospechoso o Peligro."}
    HIDE_LEGIT_DEFAULT = False

    def __init__(self, main):
        super().__init__(main)
        self._seen: set[tuple] = set()
        self._dns: dict[str, str] = {}
        self._last: list[network.Conn] = []
        bar = self.layout().itemAt(1).layout()
        self.port = QLineEdit()
        self.port.setPlaceholderText("Puerto (p. ej. 22, 80, 8000-8100)")
        self.port.setClearButtonEnabled(True)
        self.port.setMinimumWidth(200)
        self.port.setMaximumWidth(250)
        self.port.setToolTip("Como «netstat -tunap | grep :PUERTO», pero exacto: el 443 no\n"
                             "encuentra el 4430. Mira el puerto local y el remoto.\n"
                             "Admite varios separados por comas y rangos (8000-8100).")
        self.port.textChanged.connect(self._on_port)
        bar.insertWidget(1, self.port)
        self.search.setMinimumWidth(160)
        self.listening = QCheckBox("Solo los que escuchan")
        self.listening.setToolTip("Solo los programas que esperan conexiones (como «netstat -tlnp»).")
        self.listening.toggled.connect(self._on_port)
        bar.insertWidget(2, self.listening)
        self.view.setIconSize(QSize(20, 20))  # los iconos de estado, legibles (16 px se quedan cortos)

    def obj_identity(self, obj):
        return obj.key

    def _on_port(self, *_args) -> None:
        ports = parse_ports(self.port.text())
        only_listen = self.listening.isChecked()
        if ports is None and not only_listen:
            self.proxy.predicate = None
        else:
            def match(c: network.Conn) -> bool:
                if only_listen and not is_listening(c):
                    return False
                return ports is None or c.lport in ports or c.rport in ports
            self.proxy.predicate = match
        self.port.setStyleSheet("" if ports is not None or not self.port.text().strip()
                                else f"border: 1px solid {theme.SEVERITY_COLOR[Severity.HIGH]};")
        self.proxy.invalidateFilter()
        self.after_filter()

    def refresh(self, quiet: bool = False) -> None:
        if self.loading:
            return
        self.loading = True
        if not quiet:
            self.status.setText("Leyendo conexiones…")
        run_task(lambda _p: network.snapshot(), self._fill, self._failed)

    def _failed(self, msg: str) -> None:
        self.loading = False
        self.status.setText(f"No se pudieron leer las conexiones: {msg}")

    def _fill(self, conns: list[network.Conn]) -> None:
        self.loading = False
        first = not self.loaded_once
        self.loaded_once = True
        self._last = conns
        ident = self.remember_selection()
        scroll = self.view.verticalScrollBar().value()
        self.view.setUpdatesEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        new_brush = QBrush(QColor(60, 160, 90, 70))
        for c in sorted(conns, key=lambda c: (-c.severity, c.process, c.lport)):
            items = self._row(c)
            if not first and c.key not in self._seen:
                for it in items:
                    it.setBackground(new_brush)
            self.model.appendRow(items)
        self._seen = {c.key for c in conns}
        self.view.setUpdatesEnabled(True)
        self.after_filter()
        if first:
            self.resize_columns()
        self.restore_selection(ident)
        self.view.verticalScrollBar().setValue(scroll)

    def _row(self, c: network.Conn):
        local = f"{c.laddr}:{c.lport}" if c.laddr else ""
        remote = f"{c.raddr}:{c.rport}" if c.raddr else ""
        status = STATUS_ES.get(c.status, c.status)
        if is_listening(c):
            status = "Escuchando" + (" (todas las interfaces)" if c.laddr in ("0.0.0.0", "::") else "")
        items = [
            common.severity_item(c.severity),
            common.text_item(c.process or ("(sin permiso para verlo)" if c.status in ("LISTEN", "ESTABLISHED")
                                           or is_listening(c) else "—"), c.exe),
            common.text_item(str(c.pid or ""), sort=c.pid or 0),
            common.text_item(c.proto.upper()),
            common.text_item(local),
            common.text_item(remote),
            common.text_item(status),
            common.text_item(self._dns.get(c.raddr, "")),
        ]
        items[0].setData(c, common.DATA_ROLE)
        # UDP no tiene estados: si ya tiene destino, cuenta como conectada.
        shown = "Escuchando" if is_listening(c) else (status or ("Conectada" if c.raddr else ""))
        kind, why = STATUS_ICON.get(shown, ("", ""))
        items[0].setIcon(status_icon(kind))
        if why:
            items[0].setToolTip(f"{why}\n{items[0].toolTip()}")
        common.tint_row(items, c.severity)
        return items

    def detail_html(self, c: network.Conn) -> str:
        e = common.escape
        what = describe.one_line(c.process, c.exe)
        html = [f"<h3>{e(c.process or 'Proceso desconocido')} "
                f"<span style='color:{theme.MUTED}'>(PID {c.pid or '?'})</span></h3>"]
        if what:
            html.append(f"<p><b>¿Qué es?</b> {e(what)}</p>")
        if c.raddr:
            kind = "una dirección de internet" if network.is_public(c.raddr) else "tu red local o este equipo"
            html.append(f"<p>Conectado a <b>{e(c.raddr)}</b>, puerto {c.rport} ({kind}). "
                        f"<a href='atalaya:/dns?x'>¿De quién es esta IP?</a></p>")
            port = c.rport
        else:
            html.append(f"<p>Espera conexiones en el puerto <b>{c.lport}</b> ({c.proto.upper()}).</p>")
            port = c.lport
        if hint := ports.hint(port, c.proto):
            html.append(f"<p><b>¿De qué es ese puerto?</b> {e(hint)}</p>")
        html.append("<p><b>Avisos:</b></p>" + common.flags_html(c.flags))
        if c.exe:
            html.append(f"<p><b>Ejecutable:</b> {e(c.exe)}</p>")
        return "".join(html)

    def on_link(self, action: str, arg: str) -> None:
        c = self.current_obj()
        if action == "dns" and c is not None:
            self._lookup(c)

    def _lookup(self, c: network.Conn) -> None:
        addr = c.raddr

        def done(name: str) -> None:
            self._dns[addr] = name or "(sin nombre)"
            self.detail.append(f"<p><b>Nombre de {common.escape(addr)}:</b> "
                               f"{common.escape(self._dns[addr])}</p>")
            self.refresh(quiet=True)

        run_task(lambda _p: network.reverse_dns(addr), done)

    def menu_actions(self, menu: QMenu, c: network.Conn) -> None:
        if c.raddr:
            menu.addAction("Averiguar el nombre de la IP remota", lambda: self._lookup(c))
            menu.addAction("Copiar la IP remota", lambda: copy_text(c.raddr))
            if network.is_public(c.raddr):
                menu.addAction("Ver quién es el dueño de la IP (web)",
                               lambda: _open(f"https://ipinfo.io/{c.raddr}"))
        if c.process:
            menu.addAction("Buscar en internet qué es este programa", lambda: search_web(c.process))
        if c.exe and not c.exe.startswith("/memfd:"):
            exe = c.exe.removesuffix(" (deleted)")
            menu.addAction("Analizar el ejecutable (VirusTotal / cadenas)",
                           lambda: self.main.analyze_file(exe))
        if c.pid:
            menu.addAction("Ir al proceso", lambda: self.main.show_process(c.pid))


def is_listening(c: network.Conn) -> bool:
    return c.status == "LISTEN" or (c.proto.startswith("udp") and not c.raddr)


def parse_ports(text: str) -> set[int] | None:
    """«22, 80, 8000-8100» -> {22, 80, 8000..8100}. None si está vacío o no se entiende."""
    text = text.strip().lstrip(":")
    if not text:
        return None
    ports: set[int] = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()) or int(a) > int(b) or int(b) > 65535:
                return None
            ports.update(range(int(a), int(b) + 1))
        elif part.isdigit() and int(part) <= 65535:
            ports.add(int(part))
        else:
            return None
    return ports or None


def _open(url: str) -> None:
    from PySide6.QtCore import QUrl
    from PySide6.QtGui import QDesktopServices
    QDesktopServices.openUrl(QUrl(url))
