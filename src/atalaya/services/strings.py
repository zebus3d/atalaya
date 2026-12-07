"""Extraer cadenas legibles de un binario (como `strings` / Strings de Sysinternals).

Se buscan ASCII y UTF-16LE, y se resaltan las que suelen delatar a un malware: URLs,
IPs, rutas de sistema, órdenes de shell, carteras de criptomonedas.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 256 * 1024 * 1024   # no leer más de 256 MiB de un fichero
MAX_RESULTS = 500_000


@dataclass(frozen=True)
class FoundString:
    offset: int
    encoding: str
    text: str
    tag: str = ""


_INTERESTING: list[tuple[str, re.Pattern[str]]] = [
    ("URL", re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]{4,}", re.I)),
    ("IP", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("Shell", re.compile(r"/bin/(?:ba|z|da)?sh\b|/dev/tcp/|\bchmod\s+\+x|\bcurl\b|\bwget\b")),
    ("Persistencia", re.compile(r"crontab|systemctl|/etc/rc\.local|\.bashrc|ld\.so\.preload|"
                                r"authorized_keys|/etc/systemd/")),
    ("Credenciales", re.compile(r"/etc/shadow|/etc/passwd|id_rsa|\.ssh/|password|passwd", re.I)),
    ("Cripto", re.compile(r"stratum\+tcp|xmrig|monero|\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
    ("Ocultación", re.compile(r"LD_PRELOAD|/proc/self|ptrace|prctl|memfd_create")),
]


def classify(text: str) -> str:
    for tag, rx in _INTERESTING:
        if rx.search(text):
            return tag
    return ""


def extract(data: bytes, min_len: int = 4) -> list[FoundString]:
    """Cadenas ASCII imprimibles y UTF-16LE de al menos `min_len` caracteres."""
    out: list[FoundString] = []
    ascii_rx = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    for m in ascii_rx.finditer(data):
        text = m.group().decode("ascii")
        out.append(FoundString(m.start(), "ASCII", text, classify(text)))
        if len(out) >= MAX_RESULTS:
            return out
    wide_rx = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in wide_rx.finditer(data):
        text = m.group().decode("utf-16-le")
        out.append(FoundString(m.start(), "UTF-16", text, classify(text)))
        if len(out) >= MAX_RESULTS:
            break
    out.sort(key=lambda s: s.offset)
    return out


def extract_file(path: str | Path, min_len: int = 4) -> tuple[list[FoundString], bool]:
    """Devuelve (cadenas, truncado). `truncado` es True si el fichero pasa de MAX_BYTES."""
    p = Path(path)
    with p.open("rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    truncated = len(data) > MAX_BYTES
    return extract(data[:MAX_BYTES], min_len), truncated
