"""Colores y hoja de estilo. Todo el aspecto vive aquí."""

from __future__ import annotations

from PySide6.QtGui import QColor

from ..services.findings import Severity

BG = "#16181d"
SURFACE = "#1f2229"
SURFACE_ALT = "#272b34"
BORDER = "#343944"
TEXT = "#e6e8ee"
MUTED = "#9aa1ae"
ACCENT = "#4f8cff"

# Semáforo: verde = bien, azul = información, ámbar = revisar, naranja/rojo = peligro.
SEVERITY_COLOR = {
    Severity.INFO: "#5bbf7a",
    Severity.LOW: "#d9c34a",
    Severity.MEDIUM: "#f0913a",
    Severity.HIGH: "#ef5350",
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
QWidget {{ background-color: {BG}; color: {TEXT}; font-size: 13px; }}
QToolTip {{ background-color: {SURFACE_ALT}; color: {TEXT}; border: 1px solid {BORDER};
           padding: 6px; }}
QFrame#Sidebar {{ background-color: {SURFACE}; border-right: 1px solid {BORDER}; }}
QPushButton#NavButton {{ text-align: left; padding: 10px 14px; border: none; border-radius: 8px;
                         background: transparent; color: {MUTED}; font-size: 14px; }}
QPushButton#NavButton:checked {{ background-color: {SURFACE_ALT}; color: {TEXT}; }}
QPushButton#NavButton:hover {{ color: {TEXT}; }}
QLabel#AppTitle {{ font-size: 20px; font-weight: 600; padding: 6px 8px 14px 8px;
                   background: transparent; }}
QLabel#PageTitle {{ font-size: 22px; font-weight: 600; background: transparent; }}
QLabel#PageHelp {{ color: {MUTED}; background: transparent; }}
QLabel#Muted {{ color: {MUTED}; background: transparent; }}
QLabel#BigStatus {{ font-size: 24px; font-weight: 600; background: transparent; }}
QFrame#Card {{ background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#Card QLabel {{ background: transparent; }}
QFrame#Banner {{ background-color: #2a2617; border: 1px solid #5a4d1f; border-radius: 8px; }}
QFrame#Banner QLabel {{ background: transparent; color: #f1dc8a; }}
QPushButton {{ background-color: {SURFACE_ALT}; border: 1px solid {BORDER}; border-radius: 7px;
               padding: 7px 14px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: {MUTED}; border-color: {SURFACE_ALT}; }}
QPushButton#Primary {{ background-color: {ACCENT}; border: none; color: white; font-weight: 600; }}
QPushButton#Primary:hover {{ background-color: #6a9eff; }}
QPushButton#Primary:disabled {{ background-color: #2f456e; color: #b8c6e0; }}
QPushButton#Huge {{ background-color: {ACCENT}; border: none; color: white; font-size: 18px;
                    font-weight: 600; padding: 16px 34px; border-radius: 12px; }}
QPushButton#Huge:hover {{ background-color: #6a9eff; }}
QPushButton#Huge:disabled {{ background-color: #2f456e; color: #b8c6e0; }}
QPushButton#Danger {{ border-color: #7a3b3b; }}
QPushButton#Danger:hover {{ background-color: #5a2727; border-color: #ef5350; }}
QLineEdit, QPlainTextEdit, QTextBrowser, QSpinBox, QComboBox {{
    background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 7px; padding: 6px; }}
QLineEdit:focus {{ border-color: {ACCENT}; }}
QTreeView, QTableView, QListWidget {{ background-color: {SURFACE}; alternate-background-color: #22262e;
    border: 1px solid {BORDER}; border-radius: 8px; gridline-color: {BORDER};
    selection-background-color: #2c4675; selection-color: {TEXT}; }}
QHeaderView::section {{ background-color: {SURFACE_ALT}; color: {MUTED}; border: none;
    border-right: 1px solid {BORDER}; padding: 6px; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; border-radius: 8px; top: -1px; }}
QTabBar::tab {{ background: {SURFACE}; color: {MUTED}; padding: 8px 16px; border: 1px solid {BORDER};
                border-bottom: none; border-top-left-radius: 7px; border-top-right-radius: 7px; }}
QTabBar::tab:selected {{ background: {SURFACE_ALT}; color: {TEXT}; }}
QProgressBar {{ background-color: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px;
                text-align: center; height: 14px; }}
QProgressBar::chunk {{ background-color: {ACCENT}; border-radius: 6px; }}
QCheckBox {{ background: transparent; spacing: 8px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid #5a6170; border-radius: 4px;
                       background-color: {SURFACE}; }}
QCheckBox::indicator:hover {{ border-color: {ACCENT}; }}
QCheckBox::indicator:checked {{ background-color: {ACCENT}; border-color: {ACCENT};
                               image: url(CHECK_SVG); }}
QScrollArea {{ border: none; }}
QSplitter::handle {{ background-color: {BG}; }}
QMenu {{ background-color: {SURFACE}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 6px 22px; border-radius: 5px; }}
QMenu::item:selected {{ background-color: {SURFACE_ALT}; }}
"""
