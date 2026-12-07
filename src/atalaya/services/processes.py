"""Procesos (el «Process Explorer» de Atalaya): árbol, detalles y heurísticas."""

from __future__ import annotations

import os
import shutil
import signal
from dataclasses import dataclass, field

import psutil

from . import describe, gpu, pkgowner, privileged, trust
from .findings import Flag, Severity, worst
from .paths import is_hidden_path, is_writable_exec_location

# Puertos que los troyanos y las shells inversas usan por costumbre. No prueban nada,
# pero un proceso escuchando o conectado a uno de estos merece una mirada.
SUSPICIOUS_PORTS = frozenset({1337, 31337, 4444, 5555, 6666, 6667, 6697, 9001, 12345, 54321})

# Variables de entorno que permiten inyectar código en un proceso.
INJECTION_ENV = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    name: str
    exe: str
    cmdline: str
    user: str
    cpu: float
    rss: int
    started: float
    status: str
    kernel_thread: bool
    vram: int = 0  # bytes de memoria de vídeo (0 si no usa la GPU o no se puede leer)
    flags: list[Flag] = field(default_factory=list)
    description: str = ""
    verified: bool = False
    exe_from_cmdline: bool = False

    @property
    def severity(self) -> Severity:
        return worst(self.flags)

    @property
    def key(self) -> str:
        return f"process|{self.exe.removesuffix(' (deleted)') or self.name}"

    @property
    def hideable(self) -> bool:
        return trust.hideable(self.verified, self.key, self.flags)


def _safe(fn, default):
    try:
        return fn()
    except (psutil.Error, OSError):
        return default


def _raw_exe(pid: int) -> str:
    """readlink de /proc/PID/exe tal cual: conserva el sufijo « (deleted)» y el
    «/memfd:» que psutil a veces limpia, y que son justo lo interesante."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def assess(name: str, exe_raw: str, cmdline: list[str], env: dict[str, str] | None,
           uid: int | None, kernel_thread: bool) -> list[Flag]:
    """Heurísticas sobre un proceso. Función pura para poder probarla."""
    flags: list[Flag] = []
    if kernel_thread:
        return flags

    exe = exe_raw.removesuffix(" (deleted)")
    if exe_raw.endswith(" (deleted)"):
        flags.append(Flag(Severity.HIGH,
                          "El ejecutable se borró del disco mientras corre (típico de malware "
                          "que se borra para no dejar rastro; también pasa tras actualizar)."))
    if exe.startswith("/memfd:"):
        flags.append(Flag(Severity.HIGH,
                          "Se ejecuta desde memoria (memfd), sin fichero en disco: técnica "
                          "habitual de malware «fileless»."))
    if exe and is_writable_exec_location(exe):
        sev = Severity.HIGH if uid == 0 else Severity.MEDIUM
        flags.append(Flag(sev, f"Se ejecuta desde una carpeta temporal o escribible: {exe}"))
    elif exe and is_hidden_path(exe) and not exe.startswith(os.path.expanduser("~/.local/")):
        flags.append(Flag(Severity.LOW, "El ejecutable está dentro de una carpeta oculta."))

    if name.startswith("[") and name.endswith("]"):
        flags.append(Flag(Severity.HIGH,
                          "Se hace pasar por un hilo del kernel ([nombre]) pero tiene ejecutable "
                          "propio: técnica de camuflaje conocida."))
    elif cmdline and cmdline[0].startswith("[") and cmdline[0].endswith("]"):
        flags.append(Flag(Severity.HIGH,
                          "Su línea de órdenes imita a un hilo del kernel."))

    if exe and not exe.startswith("/memfd:") and not exe_raw.endswith(" (deleted)"):
        packaged = pkgowner.is_packaged(exe)
        if packaged is False and not exe.startswith(os.path.expanduser("~")):
            flags.append(Flag(Severity.LOW,
                              "Ningún paquete de la distribución instaló este ejecutable."))

    if env:
        for var in INJECTION_ENV[:2]:
            if env.get(var):
                flags.append(Flag(Severity.MEDIUM, f"{var} está definido: {env[var]}"))
    return flags


def _exe_from_cmdline(cmd: list[str]) -> str:
    if not cmd:
        return ""
    first = cmd[0].split(" ", 1)[0] if len(cmd) == 1 else cmd[0]
    if first.startswith("/"):
        return first
    return shutil.which(first) or ""


def snapshot(with_env: bool = True) -> list[ProcInfo]:
    """Lista de todos los procesos visibles con sus marcas. Bloqueante (hilo)."""
    pkgowner.load()
    # Con el ayudante de administrador: ejecutable real y LD_PRELOAD de TODOS los procesos.
    root_info: dict = privileged.try_call("proc_info", default={}) or {}
    procs: list[ProcInfo] = []
    try:
        vram = gpu.vram_by_pid()
    except OSError:
        vram = {}
    attrs = ["pid", "ppid", "name", "username", "uids", "cpu_percent", "memory_info",
             "create_time", "status", "cmdline"]
    for p in psutil.process_iter(attrs, ad_value=None):
        info = p.info
        pid = info["pid"]
        cmd = info.get("cmdline") or []
        exe_raw = _raw_exe(pid) or root_info.get(str(pid), {}).get("exe", "")
        # Un hilo del kernel no tiene cmdline ni exe y su padre es kthreadd (2) o 0.
        kthread = not cmd and not exe_raw and (info.get("ppid") in (0, 2) or pid == 2)
        env = _safe(p.environ, None) if with_env and not kthread else None
        if env is None and str(pid) in root_info:
            env = root_info[str(pid)].get("inject") or None
        uids = info.get("uids")
        mem = info.get("memory_info")
        proc = ProcInfo(
            pid=pid,
            ppid=info.get("ppid") or 0,
            name=info.get("name") or "?",
            exe=exe_raw,
            cmdline=" ".join(cmd),
            user=info.get("username") or (str(uids.real) if uids else "?"),
            cpu=info.get("cpu_percent") or 0.0,
            rss=mem.rss if mem else 0,
            started=info.get("create_time") or 0.0,
            status=info.get("status") or "",
            kernel_thread=kthread,
            vram=vram.get(pid, 0),
        )
        proc.flags = assess(proc.name, exe_raw, cmd, env, uids.real if uids else None, kthread)
        if not exe_raw and not kthread:
            # Sin permiso para leer /proc/PID/exe (procesos de root o de otro usuario):
            # se usa la ruta de la línea de órdenes, que se puede falsear. Por eso
            # proc.exe_from_cmdline queda a True y la interfaz lo explica.
            proc.exe = _exe_from_cmdline(cmd)
            proc.exe_from_cmdline = bool(proc.exe)
        proc.description = describe.one_line(proc.name, proc.exe)
        proc.verified = (kthread and not proc.flags) or trust.packaged_and_clean([proc.exe], proc.flags)
        procs.append(proc)
    return procs


def details(pid: int) -> dict[str, object]:
    """Todo lo que se puede leer de un proceso, para el panel de propiedades."""
    p = psutil.Process(pid)
    if privileged.active() and not os.access(f"/proc/{pid}/environ", os.R_OK):
        d = privileged.call("proc_details", pid)  # proceso de root o de otro usuario
        out: dict[str, object] = {
            "pid": pid, "exe": d["exe"], "cwd": d["cwd"], "cmdline": _safe(p.cmdline, []),
            "user": _safe(p.username, ""), "environ": {f"({d['environ_count']} variables)": ""},
            "open_files": d["open_files"], "libraries": d["libraries"], "threads": d["threads"],
            "connections": [(_Addr(*la) if la else None, _Addr(*ra) if ra else None, st)
                            for la, ra, st in d["connections"]],
        }
        out["owner_package"] = pkgowner.owner(d["exe"].removesuffix(" (deleted)")) or ""
        out["description"] = describe.describe(_safe(p.name, ""), d["exe"])
        return out
    out: dict[str, object] = {}
    out["pid"] = pid
    out["exe"] = _raw_exe(pid) or _safe(p.exe, "")
    out["cwd"] = _safe(p.cwd, "")
    out["cmdline"] = _safe(p.cmdline, [])
    out["user"] = _safe(p.username, "")
    out["environ"] = _safe(p.environ, {})
    out["open_files"] = [f.path for f in _safe(p.open_files, [])]
    out["connections"] = [
        (c.laddr, c.raddr, c.status) for c in _safe(lambda: p.net_connections("inet"), [])
    ]
    maps = _safe(lambda: p.memory_maps(grouped=True), [])
    out["libraries"] = sorted({m.path for m in maps if m.path.startswith("/")})
    out["threads"] = _safe(p.num_threads, 0)
    out["owner_package"] = pkgowner.owner(str(out["exe"]).removesuffix(" (deleted)")) or ""
    out["description"] = describe.describe(_safe(p.name, ""), str(out["exe"]))
    return out


class _Addr:
    """Dirección (ip, puerto) con los mismos atributos que las de psutil."""

    def __init__(self, ip: str, port: int):
        self.ip, self.port = ip, port

    def __bool__(self) -> bool:
        return bool(self.ip)


def send(pid: int, sig: signal.Signals) -> None:
    """Manda una señal (terminar, matar, suspender, reanudar). Lanza si no hay permiso."""
    os.kill(pid, sig)
