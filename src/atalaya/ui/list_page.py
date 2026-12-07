"""Base de las páginas con lista (procesos, red, autoarranque).

Arriba: buscador y filtros. En medio: la lista. Abajo: «¿Qué es esto?», la explicación
en lenguaje llano del elemento seleccionado. Clic derecho: acciones.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication, QStandardItemModel
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QMenu, QPushButton, QSplitter, QTreeView, QVBoxLayout, QWidget)

from ..services import trust
from ..services.findings import Severity
from . import common, theme


class FilterProxy(common.SeverityProxy):
    """Además del texto y la gravedad, oculta lo «legítimo conocido»."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.hide_legit = True
        self.predicate = None   # filtro extra de cada página: obj -> bool

    def set_hide_legit(self, on: bool) -> None:
        self.hide_legit = on
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent) -> bool:
        idx = self.sourceModel().index(row, 0, parent)
        obj = idx.data(common.DATA_ROLE)
        filtering = (self.hide_legit or self.min_severity > Severity.INFO
                     or self.filterRegularExpression().pattern() or self.predicate is not None)
        if obj is None:
            # Fila de grupo: solo se ve si se ve alguno de sus hijos (filtro recursivo).
            return not filtering
        if self.hide_legit and getattr(obj, "hideable", False):
            return False
        if self.predicate is not None and not self.predicate(obj):
            return False
        return super().filterAcceptsRow(row, parent)


class ListPage(QWidget):
    TITLE = ""
    HELP = ""
    COLUMNS: list[str] = []
    # Explicación de una cabecera al pasar el ratón (columna → texto)
    HEADER_TIPS: dict[int, str] = {0: "Riesgo: si hay algo raro en esta fila. Casi todo sale «OK»;\n"
                                      "lo que importa es lo que salga como Revisar, Sospechoso o Peligro."}
    STRETCH_COLUMN = -1
    AUTO_REFRESH_MS = 0        # 0 = sin auto-refresco
    HIDE_LEGIT_DEFAULT = True
    ONLY_SUSPICIOUS_DEFAULT = False

    def __init__(self, main):
        super().__init__()
        self.main = main
        self.loading = False
        self.loaded_once = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.addWidget(common.page_header(self.TITLE, self.HELP))

        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Buscar…")
        self.search.setClearButtonEnabled(True)
        self.search.setToolTip("Filtra por cualquier texto de la fila (nombre, ruta, usuario…).")
        self.search.textChanged.connect(self._on_search)
        bar.addWidget(self.search, 2)

        self.hide_legit = QCheckBox("Ocultar lo legítimo conocido")
        self.hide_legit.setChecked(self.HIDE_LEGIT_DEFAULT)
        self.hide_legit.setToolTip(
            "Oculta lo que instaló un paquete oficial de tu distribución y no tiene avisos,\n"
            "y lo que tú hayas marcado como «de confianza» (clic derecho).\n"
            "Lo marcado como PELIGRO no se oculta nunca.")
        self.hide_legit.toggled.connect(self._on_filters)
        bar.addWidget(self.hide_legit)

        self.only_susp = QCheckBox("Solo lo que hay que revisar")
        self.only_susp.setChecked(self.ONLY_SUSPICIOUS_DEFAULT)
        self.only_susp.setToolTip("Muestra solo lo marcado como Revisar, Sospechoso o Peligro.")
        self.only_susp.toggled.connect(self._on_filters)
        bar.addWidget(self.only_susp)

        self.auto = QCheckBox("Actualizar solo")
        self.auto.setToolTip("Vuelve a leer la lista cada pocos segundos.")
        self.auto.setVisible(self.AUTO_REFRESH_MS > 0)
        self.auto.setChecked(self.AUTO_REFRESH_MS > 0)
        self.auto.toggled.connect(self._on_auto)
        bar.addWidget(self.auto)

        self.refresh_btn = QPushButton("Actualizar")
        self.refresh_btn.setToolTip("Vuelve a leer la lista ahora.")
        self.refresh_btn.clicked.connect(self.refresh)
        bar.addWidget(self.refresh_btn)
        lay.addLayout(bar)

        self.status = QLabel("")
        self.status.setObjectName("Muted")
        lay.addWidget(self.status)

        self.model = QStandardItemModel(0, len(self.COLUMNS))
        self.model.setHorizontalHeaderLabels(self.COLUMNS)
        for col, tip in self.HEADER_TIPS.items():
            self.model.setHeaderData(col, Qt.Horizontal, tip, Qt.ToolTipRole)
        self.proxy = FilterProxy(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.hide_legit = self.HIDE_LEGIT_DEFAULT
        self.proxy.min_severity = Severity.LOW if self.ONLY_SUSPICIOUS_DEFAULT else Severity.INFO

        self.view = QTreeView()
        self.view.setModel(self.proxy)
        theme.alternate_rows(self.view)
        self.view.setUniformRowHeights(True)
        self.view.setSortingEnabled(True)
        self.view.setSelectionMode(QAbstractItemView.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._context_menu)
        self.view.selectionModel().currentRowChanged.connect(self._on_current)
        self.view.doubleClicked.connect(lambda _i: self.on_activate(self.current_obj()))
        # Ramas que el usuario ha cerrado: siguen cerradas aunque la lista se reconstruya.
        self._collapsed: set = set()
        self._restoring = False
        self.view.collapsed.connect(lambda i: self._track_branch(i, False))
        self.view.expanded.connect(lambda i: self._track_branch(i, True))
        self.view.sortByColumn(0, Qt.DescendingOrder)  # lo grave, arriba
        header = self.view.header()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setStretchLastSection(True)

        self.detail = common.ReadableBrowser()
        self.detail.setOpenExternalLinks(False)
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self._on_link)
        self.detail.setHtml(self._empty_detail())

        split = QSplitter(Qt.Vertical)
        split.addWidget(self.view)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([500, 190])
        lay.addWidget(split, 1)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(200)
        self._search_timer.timeout.connect(
            lambda: self.proxy.setFilterFixedString(self.search.text()))

    # --- ciclo de vida -------------------------------------------------------------
    def showEvent(self, event):
        super().showEvent(event)
        if not self.loaded_once:
            self.refresh()
        self._on_auto(self.auto.isChecked())

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _on_auto(self, on: bool) -> None:
        if on and self.AUTO_REFRESH_MS and self.isVisible():
            self.timer.start(self.AUTO_REFRESH_MS)
        else:
            self.timer.stop()

    def _tick(self) -> None:
        if not self.loading and QGuiApplication.applicationState() == Qt.ApplicationActive:
            self.refresh(quiet=True)

    # --- a implementar -------------------------------------------------------------
    def refresh(self, quiet: bool = False) -> None:
        raise NotImplementedError

    def detail_html(self, obj: Any) -> str:
        return ""

    def menu_actions(self, menu: QMenu, obj: Any) -> None:
        pass

    def on_activate(self, obj: Any) -> None:
        pass

    def obj_identity(self, obj: Any) -> Any:
        """Algo estable para volver a seleccionar la misma fila tras refrescar."""
        return getattr(obj, "key", None)

    # --- utilidades ----------------------------------------------------------------
    def _empty_detail(self) -> str:
        return (f"<p style='color:{theme.MUTED}'>Selecciona una fila para ver qué es, por qué "
                "está marcada y qué puedes hacer. Clic derecho para más acciones.</p>")

    def current_obj(self) -> Any:
        idx = self.view.currentIndex()
        if not idx.isValid():
            return None
        return self.proxy.index(idx.row(), 0, idx.parent()).data(common.DATA_ROLE)

    def _on_current(self, current: QModelIndex, _prev) -> None:
        obj = self.current_obj()
        self.detail.setHtml(self.detail_html(obj) if obj is not None else self._empty_detail())

    def _on_search(self, _text: str) -> None:
        self._search_timer.start()

    def _on_filters(self) -> None:
        self.proxy.hide_legit = self.hide_legit.isChecked()
        self.proxy.set_min_severity(Severity.LOW if self.only_susp.isChecked() else Severity.INFO)
        self.after_filter()

    def after_filter(self) -> None:
        self._restoring = True
        try:
            if self._collapsed:
                self._expand_except_remembered()
            else:
                self.view.expandAll()
        finally:
            self._restoring = False
        self.update_status()

    def _branch_identity(self, idx: QModelIndex) -> Any:
        idx = idx.siblingAtColumn(0)
        obj = idx.data(common.DATA_ROLE)
        if obj is not None:
            return self.obj_identity(obj)
        return ("grupo", idx.data(common.GROUP_ROLE) or idx.data())

    def _track_branch(self, idx: QModelIndex, expanded: bool) -> None:
        if self._restoring:
            return
        (self._collapsed.discard if expanded else self._collapsed.add)(self._branch_identity(idx))

    def _expand_except_remembered(self, parent: QModelIndex = QModelIndex()) -> None:
        """Abre todas las ramas menos las que cerró el usuario, sin abrirlas nunca de paso
        (abrir todo y cerrar después se ve como un parpadeo). Lo que cuelga de una rama
        cerrada se deja abierto, para que esté igual que antes si la vuelve a abrir."""
        for r in range(self.proxy.rowCount(parent)):
            idx = self.proxy.index(r, 0, parent)
            if not self.proxy.hasChildren(idx):
                continue
            self._expand_except_remembered(idx)
            if self._branch_identity(idx) not in self._collapsed:
                self.view.expand(idx)

    def update_status(self) -> None:
        total = self._count(self.model)
        shown = self._count(self.proxy)
        hidden = total - shown
        txt = f"{shown} elementos a la vista"
        if hidden:
            txt += f" · {hidden} ocultos por los filtros"
        self.status.setText(txt)

    def _count(self, model, parent=QModelIndex()) -> int:
        n = 0
        for r in range(model.rowCount(parent)):
            idx = model.index(r, 0, parent)
            if idx.data(common.DATA_ROLE) is not None:
                n += 1
            n += self._count(model, idx)
        return n

    def remember_selection(self) -> Any:
        obj = self.current_obj()
        return self.obj_identity(obj) if obj is not None else None

    def restore_selection(self, ident: Any) -> None:
        if ident is None:
            return
        idx = self._find(self.proxy, ident)
        if idx is not None:
            self.view.setCurrentIndex(idx)

    def _find(self, model, ident, parent=QModelIndex()):
        for r in range(model.rowCount(parent)):
            idx = model.index(r, 0, parent)
            obj = idx.data(common.DATA_ROLE)
            if obj is not None and self.obj_identity(obj) == ident:
                return idx
            found = self._find(model, ident, idx)
            if found is not None:
                return found
        return None

    def _context_menu(self, pos) -> None:
        obj = self.current_obj()
        if obj is None:
            return
        menu = QMenu(self)
        self.menu_actions(menu, obj)
        key = getattr(obj, "trust_key", None) or getattr(obj, "key", None)
        if isinstance(key, str):
            menu.addSeparator()
            if trust.is_trusted(key):
                menu.addAction("Dejar de confiar en esto",
                               lambda: self._set_trust(key, False))
            else:
                act = menu.addAction("Confiar en esto (ocultarlo)",
                                     lambda: self._set_trust(key, True))
                act.setToolTip("Lo añade a tu lista blanca. Si cambia, volverá a aparecer.")
        menu.exec(self.view.viewport().mapToGlobal(pos))

    def _set_trust(self, key: str, on: bool) -> None:
        trust.set_trusted(key, on)
        self.proxy.invalidateFilter()
        self.after_filter()

    def _on_link(self, url: QUrl) -> None:
        if url.scheme() == "atalaya":
            self.on_link(url.path().lstrip("/"), url.query())
        elif url.scheme() in ("http", "https"):
            QDesktopServices.openUrl(url)

    def on_link(self, action: str, arg: str) -> None:
        pass

    def resize_columns(self) -> None:
        for c in range(len(self.COLUMNS) - 1):
            self.view.resizeColumnToContents(c)
            if self.view.columnWidth(c) > 360:
                self.view.setColumnWidth(c, 360)


def copy_text(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def search_web(term: str) -> None:
    """Abre una búsqueda en el navegador. Solo por acción explícita del usuario."""
    q = QUrl("https://duckduckgo.com/")
    from PySide6.QtCore import QUrlQuery
    query = QUrlQuery()
    query.addQueryItem("q", f"linux {term} qué es")
    q.setQuery(query)
    QDesktopServices.openUrl(q)
