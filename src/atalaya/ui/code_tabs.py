"""Pestañas «Qué puede hacer» y «Código» de Analizar fichero."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QRegularExpression
from PySide6.QtGui import QColor, QFont, QFontDatabase, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                               QPlainTextEdit, QPushButton, QSplitter, QVBoxLayout,
                               QWidget)

from ..services import autoruns, disasm, elfinfo, pkgowner
from ..services.findings import Severity
from . import common, theme
from .workers import run_task

MAX_SCRIPT_BYTES = 2 * 1024 * 1024


def _fmt(color: str, bold: bool = False) -> QTextCharFormat:
    f = QTextCharFormat()
    f.setForeground(QColor(color))
    if bold:
        f.setFontWeight(QFont.Bold)
    return f


class AsmHighlighter(QSyntaxHighlighter):
    """Colores mínimos para leer ensamblador y pseudocódigo C."""

    def __init__(self, doc):
        super().__init__(doc)
        self.rules = [
            (QRegularExpression(r"^\s*[0-9a-f]+:"), _fmt(theme.CODE_COMMENT)),         # dirección
            (QRegularExpression(r"^[0-9a-f]+ <[^>]+>:"), _fmt(theme.CODE["function"], True)),     # función
            (QRegularExpression(r"\b(call|jmp|j[a-z]{1,3}|ret|syscall)\b"), _fmt(theme.CODE["jump"], True)),
            (QRegularExpression(r"<[^>]+>"), _fmt(theme.CODE["target"])),                       # destino
            (QRegularExpression(r"\b(if|else|while|for|return|do|goto|switch|case)\b"), _fmt(theme.CODE["jump"], True)),
            (QRegularExpression(r"\b(void|int|char|long|uint\d+_t|int\d+_t|undefined\d?|bool|ulong|uint)\b"),
             _fmt(theme.CODE["number"])),
            (QRegularExpression(r'"[^"]*"'), _fmt(theme.CODE["string"])),
            (QRegularExpression(r"(;|//).*$"), _fmt(theme.CODE_COMMENT)),
        ]

    def highlightBlock(self, text: str) -> None:
        for rx, fmt in self.rules:
            it = rx.globalMatch(text)
            while it.hasNext():
                m = it.next()
                self.setFormat(m.capturedStart(), m.capturedLength(), fmt)


class CapabilitiesTab(common.ReadableBrowser):
    def __init__(self):
        super().__init__()
        self.setOpenExternalLinks(True)
        self.show_empty()

    def show_empty(self) -> None:
        self.setHtml(f"<p style='color:{theme.MUTED}'>Elige un fichero para ver qué puede hacer.</p>")

    def show_loading(self) -> None:
        self.setHtml("<p>Leyendo el programa…</p>")

    def show_elf(self, path: Path, info: elfinfo.ElfInfo) -> None:
        e = common.escape
        caps = elfinfo.capabilities(info)
        traits = elfinfo.traits(info)
        pkg = pkgowner.package_of(str(path))
        html = ["<h3>¿Qué puede hacer este programa?</h3>",
                f"<p style='color:{theme.MUTED}'>Se deduce de las funciones del sistema que usa, sin "
                "ejecutarlo. Que <i>pueda</i> hacer algo no quiere decir que lo haga: un navegador "
                "se conecta a la red y un instalador ejecuta programas. Lo que importa es si encaja "
                "con lo que se supone que es.</p>"]
        if pkg:
            html.append(f"<p style='color:{theme.SEVERITY_COLOR[Severity.INFO]}'>● Este fichero lo "
                        f"instaló el paquete «{e(pkg)}» de tu distribución: estas capacidades son "
                        "las suyas normales.</p>")
        if caps:
            for c in caps:
                color = theme.SEVERITY_COLOR[c.severity]
                html.append(f"<p><b style='color:{color}'>● {e(c.title)}</b><br>{e(c.explain)}<br>"
                            f"<span style='color:{theme.CODE_COMMENT}'>Usa: {e(', '.join(c.evidence))}</span></p>")
        else:
            html.append("<p>No usa ninguna función delicada que Atalaya reconozca.</p>")
        if traits:
            html.append("<h4>Sobre el fichero</h4>" + common.flags_html(traits))
        html.append("<h4>Datos técnicos</h4><p>"
                    f"Arquitectura: {e(info.machine)} · {info.bits} bits · {e(info.elf_type)}<br>"
                    f"Enlace: {'estático' if info.static else 'dinámico (' + e(info.interpreter) + ')'}<br>"
                    f"Librerías: {e(', '.join(info.needed) or '-')}<br>"
                    f"Funciones importadas: {len(info.imports)} · funciones propias con nombre: "
                    f"{len(info.functions)}<br>"
                    f"Entropía: {info.entropy:.2f} de 8 (más de 7,4 suele ser cifrado o comprimido)</p>")
        self.setHtml("".join(html))

    def show_script(self, path: Path, text: str) -> None:
        e = common.escape
        first = text.splitlines()[0] if text else ""
        hits = []
        for n, line in enumerate(text.splitlines(), 1):
            flags = autoruns.shell_line_flags(line) + [
                f for f in autoruns.command_flags(line) if f.severity >= Severity.MEDIUM]
            for f in dict.fromkeys(flags):
                hits.append((n, line.strip(), f))
        html = [f"<h3>Es un script ({e(first[2:].strip() or 'sin intérprete')})</h3>",
                "<p>Los scripts son texto: puedes leerlo entero en la pestaña «Código».</p>"]
        if hits:
            for n, line, f in hits[:200]:
                color = theme.SEVERITY_COLOR[f.severity]
                html.append(f"<p><b style='color:{color}'>● Línea {n}</b>: {e(f.reason)}<br>"
                            f"<code>{e(line[:200])}</code></p>")
        else:
            html.append("<p>No hay ninguna línea con patrones sospechosos conocidos.</p>")
        self.setHtml("".join(html))

    def show_other(self, msg: str) -> None:
        self.setHtml(f"<p>{common.escape(msg)}</p><p style='color:{theme.MUTED}'>Esta pestaña analiza "
                     "programas de Linux (ELF) y scripts. Para otros ficheros, mira las «Cadenas» y "
                     "VirusTotal.</p>")


class CodeTab(QWidget):
    def __init__(self):
        super().__init__()
        self.path: Path | None = None
        self.info: elfinfo.ElfInfo | None = None
        lay = QVBoxLayout(self)
        intro = QLabel("Elige una función para ver su código. «Ensamblador» son las instrucciones "
                       "del procesador; «Pseudocódigo» las traduce a algo parecido a C (con el "
                       "decompilador de Ghidra, si está instalado).")
        intro.setObjectName("Muted")
        intro.setWordWrap(True)
        lay.addWidget(intro)

        split = QSplitter(Qt.Horizontal)
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Buscar función…")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self._filter)
        ll.addWidget(self.filter)
        self.funcs = QListWidget()
        theme.alternate_rows(self.funcs)
        self.funcs.currentItemChanged.connect(lambda *_: self._show_asm())
        ll.addWidget(self.funcs, 1)
        split.addWidget(left)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        self.asm_btn = QPushButton("Ensamblador")
        self.asm_btn.setToolTip("Instrucciones del procesador de la función elegida (objdump).")
        self.asm_btn.clicked.connect(self._show_asm)
        self.dec_btn = QPushButton("Pseudocódigo C")
        self.dec_btn.setObjectName("Primary")
        self.dec_btn.setToolTip("Traduce la función a pseudocódigo con el decompilador de Ghidra\n"
                                "(necesita rizin + rz-ghidra). Puede tardar unos segundos.")
        self.dec_btn.clicked.connect(self._show_decompiled)
        bar.addWidget(self.asm_btn)
        bar.addWidget(self.dec_btn)
        bar.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        bar.addWidget(self.status)
        rl.addLayout(bar)
        self.code = QPlainTextEdit()
        self.code.setReadOnly(True)
        self.code.setLineWrapMode(QPlainTextEdit.NoWrap)
        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        self.code.setFont(mono)
        self.highlighter = AsmHighlighter(self.code.document())
        rl.addWidget(self.code, 1)
        split.addWidget(right)
        split.setSizes([260, 800])
        lay.addWidget(split, 1)
        self.clear()

    def clear(self) -> None:
        self.path, self.info = None, None
        self.funcs.clear()
        self.code.setPlainText("")
        self.asm_btn.setEnabled(False)
        self.dec_btn.setEnabled(False)
        self.status.setText("")

    def set_elf(self, path: Path, info: elfinfo.ElfInfo) -> None:
        self.clear()
        self.path, self.info = path, info
        entry = QListWidgetItem(f"▶ Punto de entrada  ({info.entry:#x})")
        entry.setData(Qt.UserRole, (info.entry, None))
        entry.setToolTip("Por donde empieza a ejecutarse el programa.")
        self.funcs.addItem(entry)
        funcs = info.functions
        for i, f in enumerate(funcs):
            stop = f.value + f.size if f.size else (funcs[i + 1].value if i + 1 < len(funcs) else f.value + 512)
            item = QListWidgetItem(f"{f.name}  ({f.value:#x})")
            item.setData(Qt.UserRole, (f.value, stop))
            self.funcs.addItem(item)
        if not funcs:
            note = QListWidgetItem("(sin nombres de función: el programa está «stripped»)")
            note.setFlags(Qt.NoItemFlags)
            self.funcs.addItem(note)
        self.asm_btn.setEnabled(disasm.has_objdump())
        self.dec_btn.setEnabled(True)
        self.funcs.setCurrentRow(0)

    def set_script(self, text: str) -> None:
        self.clear()
        self.code.setPlainText(text)
        self.status.setText("Script: se muestra tal cual.")

    def _filter(self, text: str) -> None:
        t = text.lower()
        for i in range(self.funcs.count()):
            it = self.funcs.item(i)
            it.setHidden(bool(t) and t not in it.text().lower())

    def _selected(self):
        it = self.funcs.currentItem()
        return it.data(Qt.UserRole) if it else None

    def _show_asm(self) -> None:
        sel = self._selected()
        if not sel or not self.path:
            return
        start, stop = sel
        if stop is None:
            stop = start + 256
        path = self.path
        self.status.setText("Desensamblando…")
        run_task(lambda _p: disasm.disassemble(path, start, stop), self._set_code, self._error)

    def _show_decompiled(self) -> None:
        sel = self._selected()
        if not sel or not self.path:
            return
        path, start = self.path, sel[0]
        self.status.setText("Decompilando… (puede tardar)")
        self.dec_btn.setEnabled(False)
        run_task(lambda _p: disasm.decompile(path, start), self._set_code, self._error)

    def _set_code(self, text: str) -> None:
        self.dec_btn.setEnabled(True)
        self.status.setText("")
        self.code.setPlainText(text)

    def _error(self, msg: str) -> None:
        self.dec_btn.setEnabled(True)
        self.status.setText("")
        self.code.setPlainText(msg.split(": ", 1)[-1])


def load_target(path: Path):
    """En un hilo: devuelve ('elf', info) | ('script', texto) | ('other', mensaje)."""
    if elfinfo.is_elf(path):
        pkgowner.load()
        return "elf", elfinfo.parse(path)
    with open(path, "rb") as fh:
        head = fh.read(MAX_SCRIPT_BYTES)
    if head.startswith(b"#!") and b"\0" not in head[:4096]:
        return "script", head.decode("utf-8", errors="replace")
    return "other", "No es un programa de Linux (ELF) ni un script."
