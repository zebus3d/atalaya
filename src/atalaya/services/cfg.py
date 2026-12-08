"""Grafo de flujo de una función: bloques de instrucciones unidos por saltos.

Se construye con objdump (ya hace falta para el ensamblador), así que no depende de rizin:
1. Se desensambla un trozo desde el inicio de la función, con los bytes de cada instrucción.
2. Se parte en bloques: empieza uno en cada destino de salto y tras cada salto o «ret».
3. Solo se quedan los bloques alcanzables desde el inicio (lo que sigue a la función no).
4. Las flechas que vuelven hacia atrás en el recorrido son bucles.

La colocación de las cajas la hace Graphviz (`dot`, en C) si está instalado; si no, un
colocado por capas sencillo. Nada de esto ejecuta el programa.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .disasm import ToolMissing, has_objdump, install_hint

MAX_INSNS = 20_000        # una función más grande que esto no se dibuja entera
SCAN_WITHOUT_END = 0x4000  # bytes que se leen si no se sabe dónde acaba la función


@dataclass
class Insn:
    addr: int
    raw: bytes
    mnemonic: str
    operands: str
    target: int | None = None      # destino de un salto/llamada directo
    target_name: str = ""          # <función+0x..> que pone objdump
    ref: int | None = None         # dirección de datos que usa (comentario «# 2010» de objdump)
    string: str = ""               # texto que hay en `ref`, si es una cadena legible

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.operands}".strip()

    @property
    def is_cond_jump(self) -> bool:
        return self.mnemonic.startswith("j") and self.mnemonic not in ("jmp",)

    @property
    def is_jump(self) -> bool:
        return self.mnemonic == "jmp"

    @property
    def ends_flow(self) -> bool:
        return self.mnemonic in ("ret", "hlt", "ud2", "iret", "iretq", "retf") or \
            self.mnemonic.startswith("ret") or (self.is_jump and self.target is None)


@dataclass
class Edge:
    src: int
    dst: int
    kind: str          # "true" (se cumple), "false" (no se cumple), "jump" (siempre)
    back: bool = False  # vuelve atrás: es un bucle
    points: list[tuple[float, float]] = field(default_factory=list)
    label_pos: tuple[float, float] | None = None


@dataclass
class Block:
    addr: int
    insns: list[Insn]
    x: float = 0.0
    y: float = 0.0

    @property
    def end(self) -> int:
        last = self.insns[-1]
        return last.addr + last.size


@dataclass
class Graph:
    start: int
    blocks: dict[int, Block]
    edges: list[Edge]
    truncated: bool = False

    @property
    def loops(self) -> int:
        return sum(1 for e in self.edges if e.back)


# --- 1. Desensamblado con bytes ---------------------------------------------------------

_LINE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(\S+)\s*(.*)$")
_TARGET = re.compile(r"^(?:0x)?([0-9a-f]+)\s*(<([^>]+)>)?$")
_REF = re.compile(r"#\s*(?:0x)?([0-9a-f]+)")
_PREFIXES = {"bnd", "notrack", "rep", "repz", "repnz", "repe", "repne", "lock", "data16", "cs",
             "ds", "es", "ss", "fs", "gs"}


def parse_objdump(text: str) -> list[Insn]:
    out: list[Insn] = []
    for line in text.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        addr, raw, mnem, ops = int(m.group(1), 16), bytes.fromhex(m.group(2)), m.group(3), m.group(4)
        # «bnd jmp …», «notrack jmp …»: el prefijo no cambia qué hace el salto.
        while mnem in _PREFIXES and ops:
            mnem, _, ops = ops.partition(" ")
            ops = ops.strip()
        insn = Insn(addr, raw, mnem, ops)
        ref = _REF.search(ops)
        if ref and not mnem.startswith("j") and mnem != "call":
            insn.ref = int(ref.group(1), 16)
        if mnem.startswith("j") or mnem == "call" or mnem.startswith("loop") or mnem == "jrcxz":
            t = _TARGET.match(ops.split("#")[0].strip())
            if t and "[" not in ops:
                insn.target = int(t.group(1), 16)
                insn.target_name = t.group(3) or ""
        out.append(insn)
    return out


def disassemble(path: str | Path, start: int, stop: int | None) -> list[Insn]:
    if not has_objdump():
        raise ToolMissing("Falta objdump. Instálalo con: " + install_hint("binutils"))
    stop = stop if stop and stop > start else start + SCAN_WITHOUT_END
    cmd = ["objdump", "-d", "-w", "-C", "-M", "intel", f"--start-address={start:#x}",
           f"--stop-address={stop:#x}", str(path)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False,
                       errors="replace", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    return parse_objdump(r.stdout)


def resolve_strings(insns: list[Insn], path: str | Path, file_offset) -> None:
    """Pone en cada instrucción el texto al que apunta (lea rdi,[rip+…] → "Clave correcta")."""
    refs = {i.ref for i in insns if i.ref is not None}
    if not refs:
        return
    found: dict[int, str] = {}
    with open(path, "rb") as f:
        for ref in refs:
            off = file_offset(ref)
            if off is None:
                continue
            f.seek(off)
            raw = f.read(120)
            end = raw.find(b"\0")
            chunk = raw[:end if end >= 0 else len(raw)]
            try:
                text = chunk.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(text) >= 3 and all(c.isprintable() or c in "\n\t" for c in text):
                found[ref] = text if end >= 0 else text + "…"
    for i in insns:
        if i.ref in found:
            i.string = found[i.ref]


# --- 2-4. Bloques, flechas y bucles -----------------------------------------------------

def build(insns: list[Insn], start: int) -> Graph:
    by_addr = {i.addr: i for i in insns}
    if start not in by_addr:
        raise ValueError("No hay código en esa dirección.")
    # Recorrido desde el inicio: qué instrucciones son alcanzables y dónde empiezan bloques.
    leaders = {start}
    seen: set[int] = set()
    todo = [start]
    truncated = False
    while todo:
        a = todo.pop()
        while a in by_addr and a not in seen:
            if len(seen) >= MAX_INSNS:
                truncated = True
                break
            seen.add(a)
            ins = by_addr[a]
            nxt = a + ins.size
            if ins.is_cond_jump or ins.is_jump:
                if ins.target is not None and ins.target in by_addr:
                    leaders.add(ins.target)
                    todo.append(ins.target)
                if ins.is_cond_jump:
                    leaders.add(nxt)
                    todo.append(nxt)
                break
            if ins.ends_flow:
                break
            a = nxt

    blocks: dict[int, Block] = {}
    for lead in sorted(leaders):
        if lead not in seen:
            continue
        cur = []
        a = lead
        while a in seen:
            ins = by_addr[a]
            cur.append(ins)
            a += ins.size
            if ins.is_cond_jump or ins.is_jump or ins.ends_flow or a in leaders:
                break
        blocks[lead] = Block(lead, cur)

    edges: list[Edge] = []
    for b in blocks.values():
        last = b.insns[-1]
        if last.is_cond_jump:
            if last.target in blocks:
                edges.append(Edge(b.addr, last.target, "true"))
            if b.end in blocks:
                edges.append(Edge(b.addr, b.end, "false"))
        elif last.is_jump:
            if last.target in blocks:
                edges.append(Edge(b.addr, last.target, "jump"))
        elif not last.ends_flow and b.end in blocks:
            edges.append(Edge(b.addr, b.end, "jump"))

    _mark_back_edges(blocks, edges, start)
    return Graph(start, blocks, edges, truncated)


def _mark_back_edges(blocks: dict[int, Block], edges: list[Edge], start: int) -> None:
    """Recorrido en profundidad sin recursión: una flecha a un bloque aún «abierto» es un bucle."""
    out: dict[int, list[Edge]] = {a: [] for a in blocks}
    for e in edges:
        out[e.src].append(e)
    state: dict[int, int] = {}  # 1 abierto, 2 cerrado
    stack = [(start, iter(out[start]))]
    state[start] = 1
    while stack:
        node, it = stack[-1]
        e = next(it, None)
        if e is None:
            state[node] = 2
            stack.pop()
            continue
        s = state.get(e.dst, 0)
        if s == 1:
            e.back = True
        elif s == 0:
            state[e.dst] = 1
            stack.append((e.dst, iter(out[e.dst])))


# --- Colocación -------------------------------------------------------------------------

def layout(g: Graph, sizes: dict[int, tuple[float, float]]) -> None:
    """Pone x, y (centro) a cada bloque y la línea de cada flecha. `sizes` en píxeles."""
    if shutil.which("dot") and len(g.blocks) <= 3000:
        try:
            _layout_dot(g, sizes)
            return
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    _layout_layers(g, sizes)


def _layout_dot(g: Graph, sizes: dict[int, tuple[float, float]]) -> None:
    dpi = 72.0
    lines = ["digraph G {", "graph [nodesep=0.5, ranksep=0.6, splines=spline];",
             "node [shape=box, fixedsize=true, label=\"\"];"]
    for a, b in g.blocks.items():
        w, h = sizes[a]
        lines.append(f"n{a:x} [width={w / dpi:.3f}, height={h / dpi:.3f}];")
    for e in g.edges:
        # Los bucles no deben empujar hacia abajo al bloque de destino.
        extra = ", constraint=false, label=\"bucle\", fontsize=11" if e.back else ""
        weight = ", weight=3" if e.kind == "false" else ""
        lines.append(f"n{e.src:x} -> n{e.dst:x} [dir=forward{extra}{weight}];")
    lines.append("}")
    r = subprocess.run(["dot", "-Tplain"], input="\n".join(lines), capture_output=True,
                       text=True, timeout=60, check=True)
    height = 0.0
    edge_pts: dict[tuple[int, int], list[list[tuple[float, float]]]] = {}
    for line in r.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "graph":
            height = float(parts[3])
        elif parts[0] == "node":
            b = g.blocks[int(parts[1][1:], 16)]
            b.x, b.y = float(parts[2]) * dpi, (height - float(parts[3])) * dpi
        elif parts[0] == "edge":
            src, dst, n = int(parts[1][1:], 16), int(parts[2][1:], 16), int(parts[3])
            pts = [(float(parts[4 + 2 * i]) * dpi, (height - float(parts[5 + 2 * i])) * dpi)
                   for i in range(n)]
            rest = parts[4 + 2 * n:]
            label = None
            if len(rest) >= 3 and rest[0] == "bucle":   # label x y estilo color
                label = (float(rest[1]) * dpi, (height - float(rest[2])) * dpi)
            edge_pts.setdefault((src, dst), []).append((pts, label))
    for e in g.edges:
        lst = edge_pts.get((e.src, e.dst))
        if lst:
            e.points, e.label_pos = lst.pop(0)


def _layout_layers(g: Graph, sizes: dict[int, tuple[float, float]]) -> None:
    """Capas por el camino más largo sin contar los bucles; dentro de la capa, por dirección."""
    fwd = [e for e in g.edges if not e.back]
    indeg = {a: 0 for a in g.blocks}
    out: dict[int, list[int]] = {a: [] for a in g.blocks}
    for e in fwd:
        indeg[e.dst] += 1
        out[e.src].append(e.dst)
    layer = {a: 0 for a in g.blocks}
    queue = [a for a, d in indeg.items() if d == 0]
    while queue:
        a = queue.pop()
        for d in out[a]:
            layer[d] = max(layer[d], layer[a] + 1)
            indeg[d] -= 1
            if indeg[d] == 0:
                queue.append(d)
    rows: dict[int, list[int]] = {}
    for a in sorted(g.blocks):
        rows.setdefault(layer[a], []).append(a)
    y = 0.0
    for n in sorted(rows):
        row = rows[n]
        h = max(sizes[a][1] for a in row)
        total = sum(sizes[a][0] for a in row) + 40 * (len(row) - 1)
        x = -total / 2
        for a in row:
            w = sizes[a][0]
            g.blocks[a].x, g.blocks[a].y = x + w / 2, y + h / 2
            x += w + 40
        y += h + 60
    for e in g.edges:
        s, d = g.blocks[e.src], g.blocks[e.dst]
        e.points = [(s.x, s.y + sizes[e.src][1] / 2), (d.x, d.y - sizes[e.dst][1] / 2)]
