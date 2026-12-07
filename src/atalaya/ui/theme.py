"""Aspecto de Atalaya: se integra con el tema del escritorio (Breeze en Plasma).

Los colores de fondo, texto, acento, botones y menús son los del sistema: Atalaya no pinta
los suyos. Solo añade dos cosas:
- Los colores de estado (OK, Revisar, Sospechoso, Peligro), con una versión para tema
  oscuro y otra para claro, todas ≥ 4,5:1 sobre el fondo de las tablas (ver doc/diseno.md).
- Tamaños de los títulos, relativos a la fuente que el usuario eligió en el escritorio.

`init(app)` lee la paleta; se vuelve a llamar si el usuario cambia de tema con Atalaya abierta.
"""

from __future__ import annotations

import weakref

from PySide6.QtGui import QColor, QGuiApplication, QPalette

from ..services.findings import Severity

# --- Colores de estado ----------------------------------------------------------------
# Oscuro: medidos sobre Breeze Dark (base #141618, alterna #1d1f22) con el tinte de fila.
SEVERITY_DARK = {
    Severity.INFO: "#6fcf8c",
    Severity.LOW: "#d9c34a",
    Severity.MEDIUM: "#f5a04f",
    Severity.HIGH: "#ff7570",
}
# Claro: los mismos tonos, oscurecidos hasta ≥ 4,5:1 sobre blanco, #f7f7f7 y su tinte.
SEVERITY_LIGHT = {
    Severity.INFO: "#17672f",
    Severity.LOW: "#6e5900",
    Severity.MEDIUM: "#954500",
    Severity.HIGH: "#ad1f27",
}

# Resaltado del desensamblado/pseudocódigo (code_tabs).
CODE_DARK = {"function": "#6fa0ff", "jump": "#f5a04f", "target": "#6fcf8c",
             "number": "#c792ea", "string": "#d9c34a"}
CODE_LIGHT = {"function": "#1f5bc4", "jump": "#954500", "target": "#17672f",
              "number": "#7b3fa8", "string": "#6e5900"}

SEVERITY_TEXT = {
    Severity.INFO: "OK",
    Severity.LOW: "Revisar",
    Severity.MEDIUM: "Sospechoso",
    Severity.HIGH: "Peligro",
}

SEVERITY_HELP = {
    Severity.INFO: "Nada raro. Solo información.",
    Severity.LOW: "Poco habitual, pero casi siempre inofensivo. Échale un vistazo si no lo reconoces.",
    Severity.MEDIUM: "Sospechoso. Comprueba qué es antes de seguir.",
    Severity.HIGH: "Patrón típico de malware o de un ataque. Investígalo ya.",
}

# Valores vivos: los rellena init() según la paleta. Se leen siempre como theme.X (no con
# `from theme import X`) para que un cambio de tema llegue a todas partes.
DARK = True
SEVERITY_COLOR: dict[Severity, str] = dict(SEVERITY_DARK)
CODE: dict[str, str] = dict(CODE_DARK)
MUTED = "#a7aebb"
ALT_ROW = "#262626"  # fondo de las filas alternas (init lo calcula del tema)
CODE_COMMENT = MUTED
FONT_BASE_PT = 10.0


def luminance(hex_color: str) -> float:
    c = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def blend(fg: str, bg: str, alpha: float) -> str:
    f = [int(fg[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(bg[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x * alpha + y * (1 - alpha)):02x}" for x, y in zip(f, b))


def muted_for(text: str, base: str) -> str:
    """Texto secundario: el del tema mezclado con el fondo, sin bajar de 4,5:1."""
    alpha = 0.68
    color = blend(text, base, alpha)
    while contrast(color, base) < 4.5 and alpha < 1.0:
        alpha = min(1.0, alpha + 0.04)
        color = blend(text, base, alpha)
    return color


def alt_row_for(base: str, dark: bool) -> str:
    """Fila alterna: el fondo apenas aclarado (oscuro) u oscurecido (claro). El AlternateBase
    de Breeze salta demasiado (#1e1e1e → #373737) y las listas parecen una cebra."""
    return blend("#ffffff", base, 0.04) if dark else blend("#000000", base, 0.035)


_STRIPED: "weakref.WeakSet" = weakref.WeakSet()


def alternate_rows(view) -> None:
    """Filas alternas en una lista o tabla, con el gris suave de Atalaya (y si cambia el tema)."""
    view.setAlternatingRowColors(True)
    _STRIPED.add(view)
    _paint_alt(view)


def _paint_alt(view) -> None:
    # Solo se fija AlternateBase: el resto de la paleta sigue heredándose del escritorio.
    pal = view.palette()
    pal.setColor(QPalette.AlternateBase, QColor(ALT_ROW))
    view.setPalette(pal)


def init(app: QGuiApplication) -> None:
    """Lee la paleta del escritorio y ajusta colores y tamaños."""
    global DARK, SEVERITY_COLOR, CODE, MUTED, CODE_COMMENT, FONT_BASE_PT, ALT_ROW
    pal = app.palette()
    base = pal.color(QPalette.Base).name()
    text = pal.color(QPalette.Text).name()
    DARK = luminance(pal.color(QPalette.Window).name()) < 0.18
    SEVERITY_COLOR = dict(SEVERITY_DARK if DARK else SEVERITY_LIGHT)
    CODE = dict(CODE_DARK if DARK else CODE_LIGHT)
    ALT_ROW = alt_row_for(base, DARK)
    MUTED = muted_for(text, ALT_ROW)  # ≥ 4,5:1 también sobre la fila alterna
    CODE_COMMENT = MUTED
    FONT_BASE_PT = app.font().pointSizeF() if app.font().pointSizeF() > 0 else 10.0
    for view in list(_STRIPED):
        _paint_alt(view)


def severity_qcolor(sev: Severity, alpha: int = 255) -> QColor:
    c = QColor(SEVERITY_COLOR[sev])
    c.setAlpha(alpha)
    return c


def build_qss() -> str:
    """Hoja mínima: solo tamaños de títulos y el aviso. Nada de fondos ni bordes del sistema.

    Ojo: una regla QSS sobre un widget hace que Qt deje de dibujarlo con el estilo nativo,
    así que aquí solo van widgets que Breeze no dibuja (etiquetas) o el aviso.
    """
    f = FONT_BASE_PT
    warn = SEVERITY_COLOR[Severity.LOW]
    return f"""
QLabel#AppTitle {{ font-size: {f * 1.45:.1f}pt; font-weight: 600; padding: 2px 6px 10px 6px; }}
QLabel#PageTitle {{ font-size: {f * 1.45:.1f}pt; font-weight: 600; }}
QLabel#PageHelp, QLabel#Muted {{ color: {MUTED}; }}
QLabel#BigStatus {{ font-size: {f * 1.7:.1f}pt; font-weight: 600; }}
QLabel#CardTitle {{ font-weight: 600; }}
QFrame#Banner {{ background-color: {blend(warn, _window_hex(), 0.12)};
                 border: 1px solid {blend(warn, _window_hex(), 0.55)}; border-radius: 6px; }}
QFrame#Banner QLabel {{ background: transparent; }}
"""


def _window_hex() -> str:
    app = QGuiApplication.instance()
    return app.palette().color(QPalette.Window).name() if app else ("#202326" if DARK else "#eff0f1")


# Estilo de los documentos HTML (paneles de detalle): interlineado y títulos.
def doc_css() -> str:
    return f"""
p, li {{ line-height: 125%; margin-top: 0px; margin-bottom: 7px; }}
h3 {{ font-size: {FONT_BASE_PT * 1.2:.1f}pt; margin-bottom: 8px; }}
h4 {{ font-size: {FONT_BASE_PT * 1.08:.1f}pt; margin-top: 12px; margin-bottom: 6px; }}
code {{ font-family: monospace; }}
"""
