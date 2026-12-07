"""Hallazgos: el vocabulario común de todo lo que Atalaya marca como sospechoso."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Gravedad de un hallazgo. El orden importa: se ordena y se colorea por él."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return {0: "Info", 1: "Baja", 2: "Media", 3: "Alta"}[int(self)]


@dataclass(frozen=True)
class Flag:
    """Una señal concreta, con el porqué en lenguaje llano."""

    severity: Severity
    reason: str


def worst(flags: list[Flag] | tuple[Flag, ...]) -> Severity:
    """La gravedad más alta de una lista (INFO si está vacía)."""
    return max((f.severity for f in flags), default=Severity.INFO)


@dataclass(frozen=True)
class AuditFinding:
    """Resultado de una comprobación de la pestaña de auditoría."""

    check: str
    severity: Severity
    title: str
    detail: str = ""
