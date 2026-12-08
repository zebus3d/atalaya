"""Vista de grafo de una función: cajas con su ensamblador y flechas de colores.

Verde: el salto se da (la condición se cumple). Rojo: no se da (sigue abajo). Azul: salto
sin condición. Las flechas que vuelven hacia arriba son bucles y van más gruesas.
Pasa el ratón por una instrucción para leer qué hace; clic derecho para cambiarla.
"""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (QBrush, QColor, QFont, QFontDatabase, QFontMetricsF, QPainter,
                           QPainterPath, QPalette, QPen, QPolygonF)
from PySide6.QtWidgets import (QGraphicsItem, QGraphicsPathItem, QGraphicsScene,
                               QGraphicsSimpleTextItem, QGraphicsView)

from ..services import cfg
from ..services.findings import Severity
from ..services.patch import JCC_ES
from . import theme

PAD = 8.0
MAX_CHARS = 64

# Qué hace cada instrucción, en una frase (para el que empieza).
EXPLAIN = {
    "mov": "Copia el valor de la derecha en la izquierda.",
    "movzx": "Copia un valor pequeño rellenando con ceros.",
    "movsx": "Copia un valor pequeño conservando el signo.",
    "movsxd": "Copia un valor de 32 bits a 64 conservando el signo.",
    "lea": "Calcula una dirección (o una cuenta) y la guarda; no lee memoria.",
    "cmp": "Compara los dos valores (los resta sin guardar el resultado). El salto de después decide según esto.",
    "test": "Comprueba bits en común (un «y» sin guardar). Con el mismo registro dos veces: «¿es cero?».",
    "add": "Suma la derecha a la izquierda.", "sub": "Resta la derecha a la izquierda.",
    "inc": "Suma 1.", "dec": "Resta 1.", "neg": "Cambia el signo.",
    "imul": "Multiplica (con signo).", "mul": "Multiplica (sin signo).",
    "idiv": "Divide (con signo).", "div": "Divide (sin signo).",
    "xor": "«O exclusivo» bit a bit. Con el mismo registro dos veces lo pone a 0.",
    "and": "«Y» bit a bit.", "or": "«O» bit a bit.", "not": "Invierte todos los bits.",
    "shl": "Desplaza bits a la izquierda (multiplica por 2ⁿ).", "sal": "Desplaza bits a la izquierda.",
    "shr": "Desplaza bits a la derecha (divide por 2ⁿ, sin signo).", "sar": "Desplaza a la derecha (divide por 2ⁿ, con signo).",
    "push": "Guarda un valor en la pila.", "pop": "Saca un valor de la pila.",
    "call": "Llama a otra función y vuelve aquí al terminar.",
    "ret": "Termina la función y vuelve a quien la llamó (el resultado suele ir en eax/rax).",
    "jmp": "Salta siempre a otra dirección.",
    "nop": "No hace nada (relleno).", "endbr64": "Marca de seguridad (CET): no hace nada visible.",
    "leave": "Deshace el marco de pila de la función.", "hlt": "Detiene el procesador (no debería llegarse aquí).",
    "syscall": "Pide algo al kernel (abrir fichero, red, salir…); el número va en eax.",
    "cmove": "Copia solo si eran iguales.", "cmovne": "Copia solo si NO eran iguales.",
    "sete": "Pone 1 si eran iguales, 0 si no.", "setne": "Pone 1 si NO eran iguales, 0 si no.",
    "cdqe": "Extiende eax a rax conservando el signo.", "cqo": "Prepara rdx para una división con signo.",
}


def explain(ins: cfg.Insn) -> str:
    m = ins.mnemonic
    if ins.is_cond_jump:
        cond = JCC_ES.get(m, "se cumple su condición")
        where = f" a {ins.target:#x}" if ins.target is not None else ""
        return (f"Salto condicional: salta{where} si {cond} (según el cmp/test de antes). "
                "Si no, sigue por la flecha roja.")
    text = EXPLAIN.get(m) or EXPLAIN.get(m.rstrip("bwlq"), "")
    if ins.string:
        text += f" Usa el texto: \"{ins.string[:200]}\"."
    if m == "call" and ins.target_name:
        text += f" Aquí llama a «{ins.target_name.split('@')[0]}»."
    return text


def _mix(a: QColor, b: QColor, t: float) -> QColor:
    """Color entre a y b (t=1 → a). Borde visible en tema claro y oscuro."""
    return QColor(round(a.red() * t + b.red() * (1 - t)), round(a.green() * t + b.green() * (1 - t)),
                  round(a.blue() * t + b.blue() * (1 - t)))


def _colors(widget) -> dict[str, QColor]:
    pal = widget.palette()
    return {
        "base": pal.color(QPalette.Base), "text": pal.color(QPalette.Text),
        "border": _mix(pal.color(QPalette.Text), pal.color(QPalette.Base), 0.35), "hover": pal.color(QPalette.Highlight),
        "muted": QColor(theme.MUTED), "jump": QColor(theme.CODE["jump"]),
        "string": QColor(theme.CODE["string"]),
        "target": QColor(theme.CODE["target"]), "func": QColor(theme.CODE["function"]),
        "true": QColor(theme.SEVERITY_COLOR[Severity.INFO]),
        "false": QColor(theme.SEVERITY_COLOR[Severity.HIGH]),
        "patched": theme.severity_qcolor(Severity.LOW, 70),
    }


class BlockItem(QGraphicsItem):
    def __init__(self, block: cfg.Block, font: QFont, colors, patched: set[int], is_entry: bool):
        super().__init__()
        self.block, self.font, self.c = block, font, colors
        self.patched = patched
        self.is_entry = is_entry
        self.fm = QFontMetricsF(font)
        self.lh = self.fm.height() + 1
        self.lines = [self._line(i) for i in block.insns]
        self.w, self.h = BlockItem.size_for(block, font)
        self.hover = -1
        self.setAcceptHoverEvents(True)

    @staticmethod
    def _line(ins: cfg.Insn) -> tuple[str, str, str]:
        ops = ins.operands.split("#")[0].strip()
        if ins.target_name:
            ops = f"{ops.split()[0] if ops else ''} <{ins.target_name}>"
        elif ins.string:
            text = ins.string.replace("\n", "\\n")
            ops = f"{ops}  ; \"{text[:40]}{'…' if len(text) > 40 else ''}\""
        if len(ops) > MAX_CHARS:
            ops = ops[:MAX_CHARS - 1] + "…"
        return f"{ins.addr:x}", f"{ins.mnemonic:<6}", ops

    @staticmethod
    def size_for(block: cfg.Block, font: QFont) -> tuple[float, float]:
        fm = QFontMetricsF(font)
        lines = [BlockItem._line(i) for i in block.insns]
        w = max(fm.horizontalAdvance(a + "  " + "m" * 7 + c) for a, _b, c in lines)
        return w + 2 * PAD + 4, len(lines) * (fm.height() + 1) + 2 * PAD

    def boundingRect(self) -> QRectF:
        return QRectF(-self.w / 2, -self.h / 2, self.w, self.h)

    def line_at(self, pos: QPointF) -> int:
        i = int((pos.y() + self.h / 2 - PAD) // self.lh)
        return i if 0 <= i < len(self.lines) else -1

    def paint(self, p: QPainter, _opt, _widget=None) -> None:
        r = self.boundingRect()
        p.setBrush(QBrush(self.c["base"]))
        p.setPen(QPen(self.c["func"] if self.is_entry else self.c["border"], 2 if self.is_entry else 1))
        p.drawRoundedRect(r, 4, 4)
        p.setFont(self.font)
        x0 = r.left() + PAD
        mn_w = self.fm.horizontalAdvance("m" * 7)
        for n, (addr, mn, ops) in enumerate(self.lines):
            y = r.top() + PAD + n * self.lh
            ins = self.block.insns[n]
            row = QRectF(r.left() + 1, y, r.width() - 2, self.lh)
            if ins.addr in self.patched:
                p.fillRect(row, self.c["patched"])
            if n == self.hover:
                hl = QColor(self.c["hover"])
                hl.setAlpha(60)
                p.fillRect(row, hl)
            base = y + self.fm.ascent()
            p.setPen(self.c["muted"])
            p.drawText(QPointF(x0, base), addr)
            addr_w = self.fm.horizontalAdvance(addr + "  ")
            jumpish = ins.mnemonic.startswith("j") or ins.mnemonic in ("call", "ret")
            p.setPen(self.c["jump"] if jumpish else self.c["text"])
            p.drawText(QPointF(x0 + addr_w, base), mn)
            x = x0 + addr_w + mn_w
            if ins.string and ";" in ops:
                code, _, comment = ops.partition("  ;")
                p.setPen(self.c["text"])
                p.drawText(QPointF(x, base), code)
                p.setPen(self.c["string"])
                p.drawText(QPointF(x + self.fm.horizontalAdvance(code + "  "), base), ";" + comment)
            else:
                p.setPen(self.c["target"] if ins.target_name else self.c["text"])
                p.drawText(QPointF(x, base), ops)

    def hoverMoveEvent(self, event) -> None:
        n = self.line_at(event.pos())
        if n != self.hover:
            self.hover = n
            if n >= 0:
                ins = self.block.insns[n]
                tip = explain(ins)
                extra = "\nClic derecho: cambiar esta instrucción."
                if ins.target is not None and ins.mnemonic == "call":
                    extra += "\nDoble clic: ir a esa función."
                self.setToolTip(f"{ins.text}\n{tip}{extra}".strip())
            self.update()

    def hoverLeaveEvent(self, _event) -> None:
        self.hover = -1
        self.update()


class GraphView(QGraphicsView):
    instruction_menu = Signal(object, object)   # (Insn, posición global)
    follow = Signal(int)                         # dirección a la que ir (doble clic en call)

    def __init__(self):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        self.graph: cfg.Graph | None = None

    def sizes(self, g: cfg.Graph) -> dict[int, tuple[float, float]]:
        return {a: BlockItem.size_for(b, self.font) for a, b in g.blocks.items()}

    def show_graph(self, g: cfg.Graph, patched: set[int], keep_view: bool = False) -> None:
        center = self.mapToScene(self.viewport().rect().center()) if keep_view else None
        old_t = self.transform()
        sc = self.scene()
        sc.clear()
        self.graph = g
        c = _colors(self)
        for e in g.edges:
            self._edge(e, c)
        for b in g.blocks.values():
            item = BlockItem(b, self.font, c, patched, b.addr == g.start)
            item.setPos(b.x, b.y)
            item.setZValue(1)
            sc.addItem(item)
        sc.setSceneRect(sc.itemsBoundingRect().adjusted(-40, -40, 40, 40))
        if keep_view and center is not None:
            self.setTransform(old_t)
            self.centerOn(center)
        else:
            # Empieza arriba, en el bloque de entrada, a tamaño real.
            self.resetTransform()
            entry = g.blocks[g.start]
            top = entry.y - BlockItem.size_for(entry, self.font)[1] / 2
            self.centerOn(entry.x, top + self.viewport().height() / 2 - 30)

    def _edge(self, e: cfg.Edge, c) -> None:
        pts = [QPointF(x, y) for x, y in e.points]
        if len(pts) < 2:
            return
        path = QPainterPath(pts[0])
        if len(pts) >= 4 and (len(pts) - 1) % 3 == 0:   # spline de Graphviz: tríos de control
            for i in range(1, len(pts), 3):
                path.cubicTo(pts[i], pts[i + 1], pts[i + 2])
        else:
            for p in pts[1:]:
                path.lineTo(p)
        color = c[e.kind] if e.kind in ("true", "false") else c["func"]
        pen = QPen(color, 2.6 if e.back else 1.6)
        if e.back:
            pen.setStyle(Qt.DashLine)
        item = QGraphicsPathItem(path)
        item.setPen(pen)
        self.scene().addItem(item)
        # Punta de flecha en la dirección del último tramo.
        end = pts[-1]
        prev = path.pointAtPercent(0.97) if path.length() > 12 else pts[-2]
        v = end - prev
        length = max((v.x() ** 2 + v.y() ** 2) ** 0.5, 1e-6)
        ux, uy = v.x() / length, v.y() / length
        tip = QPolygonF([end, QPointF(end.x() - 9 * ux + 4.5 * uy, end.y() - 9 * uy - 4.5 * ux),
                         QPointF(end.x() - 9 * ux - 4.5 * uy, end.y() - 9 * uy + 4.5 * ux)])
        head = self.scene().addPolygon(tip, QPen(color), QBrush(color))
        head.setZValue(2)
        if e.back:
            mid = QPointF(*e.label_pos) if e.label_pos else path.pointAtPercent(0.5) + QPointF(4, 0)
            label = QGraphicsSimpleTextItem("bucle")
            label.setBrush(QBrush(color))
            f = QFont(self.font)
            f.setBold(True)
            label.setFont(f)
            r = label.boundingRect()
            label.setPos(mid - QPointF(r.width() / 2, r.height() / 2))
            label.setZValue(3)
            self.scene().addItem(label)

    # --- ratón -----------------------------------------------------------------------
    def _insn_at(self, view_pos):
        for item in self.items(view_pos):
            if isinstance(item, BlockItem):
                n = item.line_at(item.mapFromScene(self.mapToScene(view_pos)))
                if n >= 0:
                    return item.block.insns[n]
        return None

    def contextMenuEvent(self, event) -> None:
        ins = self._insn_at(event.pos())
        if ins is not None:
            self.instruction_menu.emit(ins, event.globalPos())

    def mouseDoubleClickEvent(self, event) -> None:
        ins = self._insn_at(event.position().toPoint())
        if ins is not None and ins.target is not None:
            self.follow.emit(ins.target)
        else:
            super().mouseDoubleClickEvent(event)

    def wheelEvent(self, event) -> None:
        if event.modifiers() & Qt.ControlModifier:
            f = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
            self.scale(f, f)
        else:
            super().wheelEvent(event)

    def fit(self) -> None:
        self.fitInView(self.scene().sceneRect(), Qt.KeepAspectRatio)

    def zoom(self, f: float) -> None:
        self.scale(f, f)
