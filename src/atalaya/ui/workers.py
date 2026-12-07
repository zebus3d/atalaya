"""Trabajo en segundo plano. Los hilos SOLO emiten señales; nunca tocan widgets."""

from __future__ import annotations

import traceback
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from ..log import log


class _Signals(QObject):
    done = Signal(object)
    error = Signal(str)
    progress = Signal(str)


class Task(QRunnable):
    """Ejecuta `fn(progress)` en el pool. `progress` es una función que emite texto."""

    def __init__(self, fn: Callable[[Callable[[str], None]], Any]):
        super().__init__()
        self.fn = fn
        self.signals = _Signals()

    def run(self) -> None:
        try:
            result = self.fn(self.signals.progress.emit)
        except Exception as exc:  # noqa: BLE001 - se pasa a la UI con su traceback al log
            log.error("tarea fallida:\n%s", traceback.format_exc())
            self.signals.error.emit(f"{type(exc).__name__}: {exc}")
            return
        self.signals.done.emit(result)


_alive: set[Task] = set()


def run_task(fn: Callable[[Callable[[str], None]], Any],
             on_done: Callable[[Any], None],
             on_error: Callable[[str], None] | None = None,
             on_progress: Callable[[str], None] | None = None) -> Task:
    """Lanza `fn` en un hilo y llama a los callbacks en el hilo de la interfaz."""
    task = Task(fn)
    task.setAutoDelete(False)
    _alive.add(task)  # que no lo recoja el GC mientras corre

    def finish(handler, value):
        _alive.discard(task)
        if handler:
            handler(value)

    task.signals.done.connect(lambda r: finish(on_done, r))
    task.signals.error.connect(lambda e: finish(on_error, e))
    if on_progress:
        task.signals.progress.connect(on_progress)
    QThreadPool.globalInstance().start(task)
    return task
