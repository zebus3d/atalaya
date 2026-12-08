"""Colorear código con Pygments (si está instalado), sin Qt: se calcula en un hilo.

Devuelve, por cada línea, tramos (inicio, longitud, clase). Inicio y longitud van en
unidades UTF-16, que es como cuenta Qt (un emoji ocupa 2)."""

from __future__ import annotations

from pathlib import Path

try:
    from pygments.lexers import get_lexer_by_name, get_lexer_for_filename
    from pygments.token import Comment, Keyword, Name, Number, Operator, String
    from pygments.util import ClassNotFound
except ImportError:  # sin Pygments: la interfaz usa sus colores básicos
    get_lexer_by_name = None

MAX_CHARS = 1024 * 1024   # más que esto se deja sin color (tardaría demasiado)

Span = tuple[int, int, str]

# El orden importa: gana la primera clase que contenga al token.
_CLASSES = () if get_lexer_by_name is None else (
    (Comment, "comment"),
    (String.Interpol, "variable"),
    (String, "string"),
    (Number, "number"),
    (Keyword, "keyword"),
    (Operator.Word, "keyword"),
    (Name.Function, "function"),
    (Name.Class, "function"),
    (Name.Decorator, "function"),
    (Name.Builtin, "builtin"),
    (Name.Variable, "variable"),
)

# Nombres de intérprete que Pygments no conoce tal cual.
_ALIASES = {"node": "javascript", "nodejs": "javascript", "dash": "sh", "ash": "sh",
            "busybox": "sh", "env": "sh", "pwsh": "powershell", "php-cgi": "php"}


def available() -> bool:
    return get_lexer_by_name is not None


def _lexer(filename: str, interp: str | None):
    opts = {"stripnl": False, "ensurenl": False}
    names = []
    if interp:
        names += [_ALIASES.get(interp, interp), interp.rstrip("0123456789.")]
    for name in names:
        try:
            return get_lexer_by_name(name, **opts)
        except ClassNotFound:
            pass
    try:
        return get_lexer_for_filename(filename, **opts)
    except ClassNotFound:
        return None


def _utf16(s: str) -> int:
    return len(s.encode("utf-16-le")) // 2


def highlight(text: str, filename: str, interp: str | None = None) -> tuple[str, list[list[Span]]] | None:
    """(nombre del lenguaje, tramos por línea), o None si no hay con qué colorear."""
    if not available() or len(text) > MAX_CHARS:
        return None
    lexer = _lexer(Path(filename).name, interp)
    if lexer is None:
        return None
    lines: list[list[Span]] = [[]]
    col = 0
    for ttype, value in lexer.get_tokens(text):
        cls = next((c for t, c in _CLASSES if ttype in t), None)
        parts = value.split("\n")
        for i, part in enumerate(parts):
            if i:
                lines.append([])
                col = 0
            n = _utf16(part)
            if cls and n:
                lines[-1].append((col, n, cls))
            col += n
    return lexer.name, lines
