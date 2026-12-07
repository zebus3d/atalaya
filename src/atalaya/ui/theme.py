"""Colores y hoja de estilo. Todo el aspecto vive aquí."""

from __future__ import annotations

from PySide6.QtGui import QColor

from ..services.findings import Severity

# Contrastes medidos (WCAG 2.2, mínimo 4,5:1 para texto). Ver doc/diseno.md.
BG = "#16181d"
SURFACE = "#1f2229"
SURFACE_ALT = "#272b34"
BORDER = "#343944"
TEXT = "#e6e8ee"          # 13,0:1 sobre SURFACE
MUTED = "#a7aebb"         # 7,1:1 sobre SURFACE · 6,4:1 sobre SURFACE_ALT
ACCENT = "#4f8cff"        # solo bordes, foco y barras (no lleva texto encima)
ACCENT_FILL = "#3a68c9"   # relleno de botón con texto blanco: 5,3:1
ACCENT_FILL_HOVER = "#3f6fd2"
CODE_COMMENT = "#949cad"  # 5,8:1 sobre SURFACE

# Escala tipográfica en puntos (sigue la escala de fuentes del escritorio).
# Razón ≈ 1,2: 9,5 · 10,5 (base) · 12 · 16,5 · 19,5
FONT_SMALL = "9.5pt"
FONT_BASE = "10.5pt"
FONT_H = "12pt"
FONT_TITLE = "16.5pt"
FONT_BIG = "19.5pt"

# Semáforo: verde = bien, azul = información, ámbar = revisar, naranja/rojo = peligro.
# Colores de texto de estado; todos ≥ 4,5:1 incluso sobre su propio tinte de fila.
SEVERITY_COLOR = {
    Severity.INFO: "#6fcf8c",
    Severity.LOW: "#d9c34a",
    Severity.MEDIUM: "#f5a04f",
    Severity.HIGH: "#ff7570",
}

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


def severity_qcolor(sev: Severity, alpha: int = 255) -> QColor:
    c = QColor(SEVERITY_COLOR[sev])
    c.setAlpha(alpha)
    return c


def _check_svg() -> str:
    """Pinta el ✓ de las casillas como SVG en la carpeta de estado (QSS necesita una ruta)."""
    from ..services.paths import state_dir
    path = state_dir() / "check.svg"
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M3.5 8.5l3 3 6-7" '
           'fill="none" stroke="white" stroke-width="2.2" stroke-linecap="round" '
           'stroke-linejoin="round"/></svg>')
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_text() != svg:
            path.write_text(svg)
    except OSError:
        return ""
    return path.as_posix()


def build_qss() -> str:
    return _qss().replace("CHECK_SVG", _check_svg())


def _qss() -> str:
    return f"""
QWidget {{ background-color: {BG}; color: {TEXT}; font-size: {FONT_BASE}; }}
QToolTip {{ background-color: {SURFACE_ALT}; color: {TEXT}; border: 1px solid {BORDER};
           padding: 6px; font-size: {FONT_BASE}; }}
QFrame#Sidebar {{ background-color: {SURFACE}; border-right: 1px solid {BORDER}; }}
QPushButton#NavButton {{ text-align: left; padding: 9px 14px; border: none; border-radius: 8px;
                         background: transparent; color: {MUTED}; font-size: 11pt; }}
QPushButton#NavButton:checked {{ background-color: {SURFACE_ALT}; color: {TEXT}; font-weight: 600; }}
QPushButton#NavButton:hover {{ color: {TEXT}; }}
QLabel#AppTitle {{ font-size: {FONT_TITLE}; font-weight: 600; padding: 6px 8px 14px 8px;
                   background: transparent; }}
QLabel#PageTitle {{ font-size: {FONT_TITLE}; font-weight: 600; background: transparent; }}
QLabel#PageHelp {{ color: {MUTED}; background: transparent; }}
QLabel#Muted {{ color: {MUTED}; background: transparent; }}
QLabel#BigStatus {{ font-size: {FONT_BIG}; font-weight: 600; background: transparent; }}
QFrame#Card {{ background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#Card QLabel {{ background: transparent; }}
QLabel#CardTitle {{ font-size: 11pt; font-weight: 600; }}
QFrame#Banner {{ background-color: #2a2617; border: 1px solid #5a4d1f; border-radius: 8px; }}
QFrame#Banner QLabel {{ background: transparent; color: #f1dc8a; }}
QPushButton {{ background-color: {SURFACE_ALT}; border: 1px solid {BORDER}; border-radius: 7px;
               padding: 7px 14px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background-color: {SURFACE}; }}
QPushButton:disabled {{ color: #7d8494; border-color: {SURFACE_ALT}; }}
QPushButton#Primary {{ background-color: {ACCENT_FILL}; border: none; color: white; font-weight: 600; }}
QPushButton#Primary:hover {{ background-color: {ACCENT_FILL_HOVER}; }}
QPushButton#Primary:disabled {{ background-color: #2a3a5c; color: #b8c6e0; }}
QPushButton#Huge {{ background-color: {ACCENT_FILL}; border: none; color: white; font-size: 13.5pt;
                    font-weight: 600; padding: 14px 32px; border-radius: 12px; }}
QPushButton#Huge:hover {{ background-color: {ACCENT_FILL_HOVER}; }}
QPushButton#Huge:disabled {{ background-color: #2a3a5c; color: #b8c6e0; }}
QPushButton#Danger {{ border-color: #7a3b3b; }}
QPushButton#Danger:hover {{ background-color: #5a2727; border-color: #ff7570; }}
QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {{
    background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 7px; padding: 6px; }}
QLineEdit:focus {{ border-color: {ACCENT}; }}
QTreeView, QTableView, QListWidget {{ background-color: {SURFACE}; alternate-background-color: #22262e;
    border: 1px solid {BORDER}; border-radius: 8px; gridline-color: {BORDER};
    selection-background-color: #2c4675; selection-color: {TEXT}; }}
QTreeView::item, QTableView::item, QListWidget::item {{ padding: 3px 2px; }}
QHeaderView::section {{ background-color: {SURFACE_ALT}; color: {MUTED}; border: none;
    border-right: 1px solid {BORDER}; padding: 6px; font-weight: 600; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; border-radius: 8px; top: -1px; }}
QTabBar::tab {{ background: {SURFACE}; color: {MUTED}; padding: 8px 16px; border: 1px solid {BORDER};
                border-bottom: none; border-top-left-radius: 7px; border-top-right-radius: 7px; }}
QTabBar::tab:selected {{ background: {SURFACE_ALT}; color: {TEXT}; font-weight: 600; }}
QProgressBar {{ background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px;
                text-align: center; min-height: 16px; }}
QProgressBar::chunk {{ background-color: {ACCENT_FILL}; border-radius: 6px; }}
QCheckBox {{ background: transparent; spacing: 8px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid #5a6170; border-radius: 4px;
                       background-color: {SURFACE}; }}
QCheckBox::indicator:hover {{ border-color: {ACCENT}; }}
QCheckBox::indicator:checked {{ background-color: {ACCENT_FILL}; border-color: {ACCENT_FILL};
                               image: url(CHECK_SVG); }}
QScrollArea {{ border: none; }}
QSplitter::handle {{ background-color: {BG}; }}
QMenu {{ background-color: {SURFACE}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 7px 22px; border-radius: 5px; }}
QMenu::item:selected {{ background-color: {SURFACE_ALT}; }}
"""


# Estilo de los documentos HTML (paneles de detalle): interlineado y títulos en la escala.
DOC_CSS = f"""
p, li {{ line-height: 125%; margin-top: 0px; margin-bottom: 7px; }}
h3 {{ font-size: {FONT_H}; margin-bottom: 8px; }}
h4 {{ font-size: 11pt; margin-top: 12px; margin-bottom: 6px; }}
code {{ font-family: monospace; }}
"""
