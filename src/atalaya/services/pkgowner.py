"""¿Qué paquete de la distribución instaló este fichero, y qué es ese paquete?

Un binario que se ejecuta y que ningún paquete instaló no es malware por sí mismo
(AppImages, cosas compiladas a mano, ~/.local/bin), pero es la primera pregunta que
hay que hacerse. Se carga UNA vez la lista completa ruta → paquete (en Arch, ~500.000
rutas en 0,7 s) y las descripciones de todos los paquetes (0,6 s); después cada
consulta es un acceso a un diccionario.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from pathlib import Path

_lock = threading.Lock()
_owner: dict[str, str] | None = None
_desc: dict[str, str] = {}
_manager: str | None = None

_C_ENV = {**os.environ, "LC_ALL": "C"}


def _run(cmd: list[str]) -> str:
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False,
                         env=_C_ENV)
    return out.stdout


def _load_pacman() -> tuple[dict[str, str], dict[str, str]]:
    owner: dict[str, str] = {}
    for line in _run(["pacman", "-Ql"]).splitlines():
        pkg, _, path = line.partition(" ")
        if path and not path.endswith("/"):
            owner[path] = pkg
    desc: dict[str, str] = {}
    name = ""
    for line in _run(["pacman", "-Qi"]).splitlines():
        if line.startswith("Name "):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("Description ") and name:
            desc[name] = line.split(":", 1)[1].strip()
    return owner, desc


def _load_dpkg() -> tuple[dict[str, str], dict[str, str]]:
    owner: dict[str, str] = {}
    for lst in Path("/var/lib/dpkg/info").glob("*.list"):
        pkg = lst.stem.split(":", 1)[0]
        try:
            for line in lst.read_text(errors="replace").splitlines():
                if line.startswith("/"):
                    owner[line.strip()] = pkg
        except OSError:
            continue
    desc = {}
    for line in _run(["dpkg-query", "-W", "-f=${Package}\t${binary:Summary}\n"]).splitlines():
        pkg, _, summary = line.partition("\t")
        desc[pkg] = summary
    return owner, desc


def _load_rpm() -> tuple[dict[str, str], dict[str, str]]:
    owner: dict[str, str] = {}
    for line in _run(["rpm", "-qa", "--qf", "[%{NAME}\t%{FILENAMES}\n]"]).splitlines():
        pkg, _, path = line.partition("\t")
        if path.startswith("/"):
            owner[path] = pkg
    desc = {}
    for line in _run(["rpm", "-qa", "--qf", "%{NAME}\t%{SUMMARY}\n"]).splitlines():
        pkg, _, summary = line.partition("\t")
        desc[pkg] = summary
    return owner, desc


def detect_manager() -> str | None:
    if shutil.which("pacman"):
        return "pacman"
    if Path("/var/lib/dpkg/info").is_dir():
        return "dpkg"
    if shutil.which("rpm"):
        return "rpm"
    return None


def _expand(owner: dict[str, str]) -> dict[str, str]:
    """Añade las variantes con /usr: en distros con /bin -> usr/bin la ruta real del
    proceso es /usr/bin/x aunque el paquete diga /bin/x (y al revés)."""
    extra = {}
    for f, pkg in owner.items():
        if f.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
            extra["/usr" + f] = pkg
        elif f.startswith("/usr/sbin/"):
            extra["/usr/bin/" + f[len("/usr/sbin/"):]] = pkg
    for k, v in extra.items():
        owner.setdefault(k, v)
    return owner


def load(force: bool = False) -> None:
    """Carga (o recarga) la base de paquetes. Bloqueante: llamar desde un hilo."""
    global _owner, _desc, _manager
    with _lock:
        if _owner is not None and not force:
            return
        _manager = detect_manager()
        loader = {"pacman": _load_pacman, "dpkg": _load_dpkg, "rpm": _load_rpm}.get(_manager or "")
        try:
            owner, desc = loader() if loader else ({}, {})
        except (OSError, subprocess.SubprocessError):
            owner, desc = {}, {}
        _owner, _desc = _expand(owner), desc


def available() -> bool:
    """True si hay gestor de paquetes conocido y la base ya está cargada."""
    return bool(_owner)


def manager() -> str | None:
    return _manager


def package_of(path: str) -> str | None:
    """Paquete propietario, o None si ninguno (o si la base no está cargada)."""
    if not _owner or not path:
        return None
    if path in _owner:
        return _owner[path]
    try:
        real = str(Path(path).resolve())
    except OSError:
        return None
    return _owner.get(real)


def is_packaged(path: str) -> bool | None:
    """True/False si se sabe; None si la base no está cargada (no se puede afirmar nada)."""
    if not _owner:
        return None
    return package_of(path) is not None


def description(pkg: str) -> str:
    return _desc.get(pkg, "")


def owner(path: str) -> str | None:
    """Como package_of, pero si la base no está cargada pregunta al gestor (más lento)."""
    if _owner:
        return package_of(path)
    cmd = {
        "pacman": ["pacman", "-Qoq", "--", path],
        "dpkg": ["dpkg", "-S", "--", path],
        "rpm": ["rpm", "-qf", "--", path],
    }.get(detect_manager() or "")
    if not cmd:
        return None
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    text = out.stdout.strip()
    return text.split(":", 1)[0] if cmd[0] == "dpkg" else text or None
