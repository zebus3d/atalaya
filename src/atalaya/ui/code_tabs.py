"""Pestañas «Qué puede hacer» y «Pseudocódigo y ensamblador» de Analizar binario."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QRegularExpression
from PySide6.QtGui import QColor, QFont, QFontDatabase, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (QApplication, QButtonGroup, QDialog, QDialogButtonBox,
                               QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMenu, QMessageBox, QPlainTextEdit, QPushButton,
                               QSplitter, QStackedWidget, QToolButton, QVBoxLayout, QWidget)

from ..services import autoruns, cfg, disasm, elfinfo, patch, pkgowner
from ..services.findings import Severity
from . import common, theme
from .graph_view import GraphView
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
        self.has_dec: bool | None = None   # None = aún no se sabe
        self.session: patch.Session | None = None
        self._req = 0   # para descartar resultados de una petición anterior
        lay = QVBoxLayout(self)
        intro = QLabel("Elige una función a la izquierda. «Grafo» la dibuja en cajas y flechas "
                       "(verde: la condición se cumple; rojo: no; los bucles, discontinuos); "
                       "clic derecho en una instrucción para cambiarla. «Pseudocódigo C» la "
                       "traduce a algo parecido a C (decompilador de Ghidra). Nada de esto "
                       "ejecuta el programa, y los cambios se guardan en una copia.")
        intro.setObjectName("Muted")
        intro.setWordWrap(True)
        lay.addWidget(intro)

        # Aviso visible cuando falta el decompilador, con el botón para instalarlo.
        self.missing = common.banner(
            "Para ver pseudocódigo C hace falta el decompilador de Ghidra para rizin "
            "(paquetes «rizin» y «rz-ghidra»), y no está instalado. El ensamblador sí "
            "funciona sin él.")
        self.install_btn = QPushButton("Instalar el decompilador…")
        self.install_btn.setObjectName("Primary")
        self.install_btn.clicked.connect(self._install)
        self.missing.layout().addWidget(self.install_btn)
        self.missing.layout().setStretch(0, 1)
        self.missing.setVisible(False)
        lay.addWidget(self.missing)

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
        self.funcs.currentItemChanged.connect(lambda *_: self._show())
        ll.addWidget(self.funcs, 1)
        self.find_btn = QPushButton("Buscar todas las funciones")
        self.find_btn.setToolTip("Analiza el binario entero con rizin, como Ghidra al abrirlo:\n"
                                 "encuentra las funciones aunque el programa no traiga nombres.\n"
                                 "Puede tardar desde segundos hasta un par de minutos.")
        self.find_btn.clicked.connect(self._find_functions)
        ll.addWidget(self.find_btn)
        split.addWidget(left)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        self.graph_btn = QPushButton("Grafo")
        self.graph_btn.setCheckable(True)
        self.graph_btn.setToolTip("La función en cajas (bloques) y flechas (saltos), como el modo\n"
                                  "visual de radare2. Rueda: desplazar · Ctrl+rueda: zoom ·\n"
                                  "arrastrar: mover · clic derecho en una instrucción: cambiarla.")
        self.dec_btn = QPushButton("Pseudocódigo C")
        self.dec_btn.setCheckable(True)
        self.dec_btn.setToolTip("Traduce la función a pseudocódigo con el decompilador de Ghidra\n"
                                "(rizin + rz-ghidra). Puede tardar unos segundos.")
        self.asm_btn = QPushButton("Ensamblador")
        self.asm_btn.setCheckable(True)
        self.asm_btn.setToolTip("Instrucciones del procesador de la función elegida (objdump).")
        self.mode = QButtonGroup(self)
        self.mode.setExclusive(True)
        self.mode.addButton(self.graph_btn)
        self.mode.addButton(self.dec_btn)
        self.mode.addButton(self.asm_btn)
        self.mode.buttonClicked.connect(lambda _b: self._show())
        bar.addWidget(self.graph_btn)
        bar.addWidget(self.dec_btn)
        bar.addWidget(self.asm_btn)
        self.zoom_box = QWidget()
        zl = QHBoxLayout(self.zoom_box)
        zl.setContentsMargins(12, 0, 0, 0)
        for text, tip, fn in (("−", "Alejar (Ctrl+rueda)", lambda: self.graph.zoom(1 / 1.25)),
                              ("+", "Acercar (Ctrl+rueda)", lambda: self.graph.zoom(1.25)),
                              ("Ver entero", "Encajar todo el grafo en la ventana", lambda: self.graph.fit())):
            b = QToolButton()
            b.setText(text)
            b.setToolTip(tip)
            b.clicked.connect(fn)
            zl.addWidget(b)
        bar.addWidget(self.zoom_box)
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
        self.graph = GraphView()
        self.graph.instruction_menu.connect(self._insn_menu)
        self.graph.follow.connect(self._follow)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.code)
        self.stack.addWidget(self.graph)
        rl.addWidget(self.stack, 1)

        # Cambios sin guardar: siempre a la vista mientras los haya.
        self.patch_bar = common.banner("")
        self.patch_label = self.patch_bar.findChild(QLabel)
        for text, fn, primary in (("Deshacer el último", self._undo_last, False),
                                  ("Descartar todos", self._discard, False),
                                  ("Guardar como copia…", self._save_copy, True)):
            b = QPushButton(text)
            if primary:
                b.setObjectName("Primary")
            b.clicked.connect(fn)
            self.patch_bar.layout().addWidget(b)
        self.patch_bar.layout().setStretch(0, 1)
        self.patch_bar.setVisible(False)
        rl.addWidget(self.patch_bar)
        split.addWidget(right)
        split.setSizes([280, 800])
        lay.addWidget(split, 1)
        self.clear()
        run_task(lambda _p: disasm.decompiler(), self._dec_known)

    # --- estado ----------------------------------------------------------------------
    def _dec_known(self, tool) -> None:
        self.has_dec = tool is not None
        self._update_controls()
        if self.has_dec and self.path and self.dec_btn.isChecked():
            self._show()

    def _update_controls(self) -> None:
        elf = self.info is not None
        self.missing.setVisible(elf and self.has_dec is False)
        self.install_btn.setVisible(disasm.install_command() is not None)
        self.dec_btn.setEnabled(elf)
        self.asm_btn.setEnabled(elf and disasm.has_objdump())
        self.graph_btn.setEnabled(elf and disasm.has_objdump())
        self.zoom_box.setVisible(self.graph_btn.isChecked() and elf)
        self.find_btn.setEnabled(elf and bool(self.has_dec))
        self.find_btn.setToolTip(self.find_btn.toolTip().split("\n\n")[0] + (
            "" if self.has_dec else "\n\nNecesita el decompilador (rizin): instálalo con el botón de arriba."))
        self.find_btn.setVisible(elf)

    def clear(self) -> None:
        self.path, self.info, self.session = None, None, None
        self._req += 1
        self.funcs.clear()
        self.code.setPlainText("")
        self.graph.scene().clear()
        self.stack.setCurrentWidget(self.code)
        self.patch_bar.setVisible(False)
        self.status.setText("")
        self._update_controls()

    def set_elf(self, path: Path, info: elfinfo.ElfInfo) -> None:
        self.clear()
        self.path, self.info = path, info
        self.session = patch.Session(path)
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
        if len(funcs) < 10:
            note = QListWidgetItem("(faltan funciones: ver abajo)")
            note.setToolTip("El programa trae pocos nombres de función o ninguno («stripped»).\n"
                            "«Buscar todas las funciones» las encuentra analizando el código.")
            note.setFlags(Qt.NoItemFlags)
            self.funcs.addItem(note)
        if not (self.dec_btn.isChecked() and self.has_dec):
            (self.graph_btn if disasm.has_objdump() else self.dec_btn).setChecked(True)
        self._update_controls()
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

    # --- acciones --------------------------------------------------------------------
    def _work_path(self) -> Path | None:
        return self.session.path if self.session else self.path

    def _show(self, keep_view: bool = False) -> None:
        self._update_controls()
        if self.graph_btn.isChecked():
            self._show_graph(keep_view)
        elif self.dec_btn.isChecked():
            self._show_decompiled()
        else:
            self._show_asm()

    # --- grafo -----------------------------------------------------------------------
    def _show_graph(self, keep_view: bool = False) -> None:
        sel = self._selected()
        if not sel or not self.path:
            return
        start, stop = sel
        path = self._work_path()
        self._req += 1
        req = self._req
        self.status.setText("Dibujando el grafo…")

        info = self.info

        def build(_p):
            insns = cfg.disassemble(path, start, stop)
            cfg.resolve_strings(insns, path, info.file_offset)
            return cfg.build(insns, start)

        def built(g: cfg.Graph) -> None:
            if req != self._req:
                return
            sizes = self.graph.sizes(g)
            run_task(lambda _p: (cfg.layout(g, sizes), g)[1],
                     lambda g2: self._graph_ready(req, g2, keep_view), self._error)

        run_task(build, built, self._error)

    def _graph_ready(self, req: int, g: cfg.Graph, keep_view: bool) -> None:
        if req != self._req:
            return
        patched = {p.addr for p in self.session.patches} if self.session else set()
        self.stack.setCurrentWidget(self.graph)
        self.graph.show_graph(g, patched, keep_view)
        loops = g.loops
        msg = (f"{len(g.blocks)} bloques · {loops} bucle{'s' if loops != 1 else ''}"
               + (" · cortado: función enorme" if g.truncated else ""))
        self.status.setText(msg)

    def _follow(self, addr: int) -> None:
        for i in range(self.funcs.count()):
            d = self.funcs.item(i).data(Qt.UserRole)
            if d and d[0] == addr:
                self.funcs.setCurrentRow(i)
                return
        self.status.setText(f"{addr:#x} no está en la lista de funciones.")

    # --- parches ---------------------------------------------------------------------
    def _insn_menu(self, ins: cfg.Insn, pos) -> None:
        if not self.session or not self.info:
            return
        menu = QMenu(self)
        x86 = self.info.machine in patch.X86
        done = self.session.patch_at(ins.addr)
        if x86 and patch.jcc_kind(ins.raw):
            cond = patch.JCC_ES.get(ins.mnemonic, "se cumple")
            inv = patch.invert(ins.raw)
            menu.addAction(f"Invertir la condición (ahora salta si {cond})",
                           lambda: self._apply(ins, inv, f"invertir {ins.mnemonic}"))
            menu.addAction("Saltar siempre (quitar la condición)",
                           lambda: self._apply(ins, patch.always(ins.raw), f"{ins.mnemonic} → saltar siempre"))
            menu.addAction("No saltar nunca (rellenar con nop)",
                           lambda: self._apply(ins, patch.never(ins.raw), f"{ins.mnemonic} → no saltar nunca"))
            menu.addSeparator()
        elif x86:
            menu.addAction("Anular esta instrucción (rellenar con nop)",
                           lambda: self._apply(ins, patch.never(ins.raw), f"{ins.mnemonic} → nop"))
        menu.addAction("Editar los bytes en hexadecimal…", lambda: self._hex_edit(ins))
        if done:
            menu.addSeparator()
            menu.addAction("Deshacer el cambio de esta instrucción", lambda: self._undo(ins.addr))
        menu.addSeparator()
        menu.addAction("Copiar la dirección", lambda: QApplication.clipboard().setText(f"{ins.addr:#x}"))
        menu.exec(pos)

    def _apply(self, ins: cfg.Insn, new: bytes, what: str) -> None:
        try:
            self.session.add(ins.addr, self.info.file_offset(ins.addr), ins.raw, new,
                             f"{what} en {ins.addr:#x}")
        except (patch.PatchError, OSError) as exc:
            QMessageBox.warning(self, "Cambiar la instrucción", str(exc))
            return
        self._patches_changed()

    def _hex_edit(self, ins: cfg.Insn) -> None:
        dlg = HexEditDialog(self, ins, self.info.bits, self.info.machine in patch.X86)
        if dlg.exec() == QDialog.Accepted:
            self._apply(ins, dlg.result_bytes, f"bytes {ins.raw.hex(' ')} → {dlg.result_bytes.hex(' ')}")

    def _undo(self, addr: int) -> None:
        self.session.undo(addr)
        self._patches_changed()

    def _undo_last(self) -> None:
        self.session.undo()
        self._patches_changed()

    def _discard(self) -> None:
        if QMessageBox.question(self, "Descartar", "¿Descartar todos los cambios?") == QMessageBox.Yes:
            self.session.patches.clear()
            self._patches_changed()

    def _patches_changed(self) -> None:
        ps = self.session.patches if self.session else []
        self.patch_bar.setVisible(bool(ps))
        if ps:
            last = "; ".join(p.what for p in ps[-3:])
            self.patch_label.setText(
                f"<b>{len(ps)} cambio{'s' if len(ps) != 1 else ''} sin guardar</b> (el original no "
                f"se toca): {common.escape(last)}{' …' if len(ps) > 3 else ''}")
            self.patch_label.setToolTip("\n".join(p.what for p in ps))
        self._show(keep_view=True)

    def _save_copy(self) -> None:
        if not self.session:
            return
        orig = self.session.original
        dest, _ = QFileDialog.getSaveFileName(self, "Guardar el binario cambiado como copia",
                                              str(orig.with_name(orig.name + ".parcheado")))
        if not dest:
            return
        try:
            self.session.save_as(Path(dest))
        except (patch.PatchError, OSError) as exc:
            QMessageBox.warning(self, "Guardar copia", str(exc))
            return
        QMessageBox.information(self, "Guardar copia",
                                f"Guardado en:\n{dest}\n\nEl original sigue igual. La copia "
                                "conserva los permisos de ejecución.")

    def _show_asm(self) -> None:
        sel = self._selected()
        if not sel or not self.path:
            return
        start, stop = sel
        if stop is None:
            stop = start + 256
        path = self._work_path()
        self.status.setText("Desensamblando…")
        run_task(lambda _p: disasm.disassemble(path, start, stop), self._set_code, self._error)

    def _show_decompiled(self) -> None:
        sel = self._selected()
        if not sel or not self.path:
            return
        if self.has_dec is False:
            self.stack.setCurrentWidget(self.code)
            self.code.setPlainText("Falta el decompilador de Ghidra (rizin + rz-ghidra).\n"
                                   "Instálalo con el botón de arriba o con:\n  "
                                   + disasm.install_hint("rizin rz-ghidra")
                                   + "\n\nMientras, puedes ver el ensamblador.")
            return
        path, start = self._work_path(), sel[0]
        self.status.setText("Decompilando… (puede tardar)")
        run_task(lambda _p: disasm.decompile(path, start), self._set_code, self._error)

    def _find_functions(self) -> None:
        if not self.path:
            return
        path = self.path
        self.find_btn.setEnabled(False)
        self.find_btn.setText("Analizando el binario…")
        run_task(lambda _p: disasm.list_functions(path),
                 lambda res: self._functions_found(path, res), self._find_failed)

    def _functions_found(self, path: Path, funcs) -> None:
        self.find_btn.setText("Buscar todas las funciones")
        if path != self.path:
            return
        self.find_btn.setEnabled(True)
        known = {self.funcs.item(i).data(Qt.UserRole)[0] for i in range(self.funcs.count())
                 if self.funcs.item(i).data(Qt.UserRole)}
        for i in reversed(range(self.funcs.count())):
            if not self.funcs.item(i).data(Qt.UserRole):
                self.funcs.takeItem(i)   # la nota de «sin nombres»
        added = 0
        for addr, size, name in funcs:
            if addr in known:
                continue
            item = QListWidgetItem(f"{name}  ({addr:#x})")
            item.setData(Qt.UserRole, (addr, addr + size if size else None))
            self.funcs.addItem(item)
            added += 1
        self.status.setText(f"{added} funciones nuevas encontradas.")

    def _find_failed(self, msg: str) -> None:
        self.find_btn.setText("Buscar todas las funciones")
        self.find_btn.setEnabled(True)
        self.status.setText("")
        self.code.setPlainText(msg.split(": ", 1)[-1])

    def _install(self) -> None:
        cmd = disasm.install_command()
        if cmd is None:
            return
        res = QMessageBox.question(
            self, "Instalar el decompilador",
            "Se van a instalar los paquetes «rizin» y «rz-ghidra» de los repositorios oficiales "
            "de tu distribución (unos 30 MB). Te pedirá la contraseña de administrador.\n\n"
            "Orden: " + " ".join(cmd[1:]) + "\n\n¿Continuar?")
        if res != QMessageBox.Yes:
            return
        self.install_btn.setEnabled(False)
        self.install_btn.setText("Instalando…")
        run_task(lambda _p: disasm.install_decompiler(), self._installed, self._install_failed)

    def _installed(self, tool) -> None:
        self.install_btn.setEnabled(True)
        self.install_btn.setText("Instalar el decompilador…")
        if tool is None:
            self._install_failed("Se instaló, pero el decompilador no responde.")
            return
        self.has_dec = True
        self.dec_btn.setChecked(True)
        self._update_controls()
        self._show()

    def _install_failed(self, msg: str) -> None:
        self.install_btn.setEnabled(True)
        self.install_btn.setText("Instalar el decompilador…")
        QMessageBox.warning(self, "Instalar el decompilador", msg.split(": ", 1)[-1])

    def _set_code(self, text: str) -> None:
        self.status.setText("")
        self.stack.setCurrentWidget(self.code)
        self.code.setPlainText(text)

    def _error(self, msg: str) -> None:
        self.status.setText("")
        self.stack.setCurrentWidget(self.code)
        self.code.setPlainText(msg.split(": ", 1)[-1])


class HexEditDialog(QDialog):
    """Editar los bytes de una instrucción viendo al momento en qué instrucciones se convierten."""

    def __init__(self, parent, ins: cfg.Insn, bits: int, x86: bool):
        super().__init__(parent)
        self.setWindowTitle(f"Editar {ins.addr:#x} en hexadecimal")
        self.ins, self.bits, self.x86 = ins, bits, x86
        self.result_bytes = ins.raw
        lay = QVBoxLayout(self)
        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        lay.addWidget(QLabel(f"Ahora: <code>{common.escape(ins.text)}</code>  —  "
                             f"{len(ins.raw)} bytes: <code>{ins.raw.hex(' ')}</code>"))
        help_ = QLabel("Escribe los bytes nuevos (dos cifras por byte). Tienen que ocupar lo "
                       "mismo que la instrucción original; si sobra sitio, rellena con <code>90</code> "
                       "(nop, no hace nada).")
        help_.setWordWrap(True)
        help_.setObjectName("Muted")
        lay.addWidget(help_)
        self.edit = QLineEdit(ins.raw.hex(" "))
        self.edit.setFont(mono)
        self.edit.textChanged.connect(self._changed)
        lay.addWidget(self.edit)
        self.preview = QLabel()
        self.preview.setFont(mono)
        self.preview.setWordWrap(True)
        self.preview.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.preview)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Ok).setText("Aplicar")
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)
        self.resize(560, 220)
        self._changed(self.edit.text())

    def _changed(self, text: str) -> None:
        ok = False
        try:
            raw = patch.parse_hex(text)
            if len(raw) != len(self.ins.raw):
                msg = f"Ocupa {len(raw)} byte{'s' if len(raw) != 1 else ''}; tienen que ser {len(self.ins.raw)}."
            else:
                ok = True
                self.result_bytes = raw
                msg = ("Quedaría así:\n" + patch.preview(raw, self.bits, self.ins.addr)) if self.x86 else \
                    "Vista previa solo disponible para x86."
        except patch.PatchError as exc:
            msg = str(exc)
        self.preview.setText(msg)
        self.buttons.button(QDialogButtonBox.Ok).setEnabled(ok)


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
