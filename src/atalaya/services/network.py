"""Conexiones de red (el «TCPView» de Atalaya)."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass, field

import psutil

from . import pkgowner, privileged, trust
from .findings import Flag, Severity, worst
from .processes import SUSPICIOUS_PORTS


@dataclass
class Conn:
    proto: str
    laddr: str
    lport: int
    raddr: str
    rport: int
    status: str
    pid: int | None
    process: str
    flags: list[Flag] = field(default_factory=list)
    exe: str = ""
    verified: bool = False

    @property
    def severity(self) -> Severity:
        return worst(self.flags)

    @property
    def trust_key(self) -> str:
        return f"process|{self.exe.removesuffix(' (deleted)') or self.process}"

    @property
    def hideable(self) -> bool:
        return trust.hideable(self.verified, self.trust_key, self.flags)

    @property
    def key(self) -> tuple:
        """Identidad de la conexión, para resaltar las nuevas y las que desaparecen."""
        return (self.proto, self.laddr, self.lport, self.raddr, self.rport, self.pid)


# Programas cuya conexión depende del script o de la orden que ejecuten, no de ellos:
# que vengan de un paquete no dice nada. Una shell inversa típica es bash, python o nc
# conectando al 443, así que nunca cuentan como «legítimo conocido» (sí si el usuario
# los marca de confianza).
SCRIPT_RUNNERS = frozenset({
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox",
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "deno", "bun",
    "php", "lua", "tclsh", "java", "pwsh",
    "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "telnet",
})


def runs_scripts(exe: str) -> bool:
    name = os.path.basename(exe.removesuffix(" (deleted)"))
    return (name in SCRIPT_RUNNERS
            or re.fullmatch(r"(python|ruby|perl|php|lua)[\d.]*", name) is not None)


def is_public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_global


def assess(c: Conn, exe_raw: str = "") -> list[Flag]:
    flags: list[Flag] = []
    listening = c.status == psutil.CONN_LISTEN or (c.proto.startswith("udp") and not c.raddr)
    if listening and c.laddr in ("0.0.0.0", "::"):
        flags.append(Flag(Severity.INFO, "Escucha en todas las interfaces (accesible desde la red)."))
    if c.rport in SUSPICIOUS_PORTS or (listening and c.lport in SUSPICIOUS_PORTS):
        flags.append(Flag(Severity.MEDIUM, "Puerto asociado a troyanos o shells inversas."))
    # Sin root no se ve el dueño de las conexiones de root. Las de DNS (53, y 853 = DNS
    # cifrado de systemd-resolved) son lo normal: no se marcan.
    if c.pid is None and c.status == psutil.CONN_ESTABLISHED and c.raddr and is_public(c.raddr) \
            and c.rport not in (53, 853):
        flags.append(Flag(Severity.LOW,
                          "Sin proceso visible (de otro usuario o del kernel; ejecuta como root "
                          "para verlo)."))
    if exe_raw.endswith(" (deleted)") or exe_raw.startswith("/memfd:"):
        flags.append(Flag(Severity.HIGH, "La conexión es de un proceso sin ejecutable en disco."))
    return flags


def snapshot() -> list[Conn]:
    """Todas las conexiones TCP/UDP IPv4/IPv6. Bloqueante (hilo)."""
    pkgowner.load()
    names: dict[int, str] = {}
    exes: dict[int, str] = {}
    out: list[Conn] = []
    root_info: dict = {}
    raw = None
    if privileged.active():  # con el ayudante se ve el proceso de TODAS las conexiones
        rows = privileged.try_call("net")
        if rows is not None:
            raw = [_Raw(r) for r in rows]
            root_info = privileged.try_call("proc_info", default={}) or {}
    if raw is None:
        raw = psutil.net_connections(kind="inet")
    for sc in raw:
        proto = ("tcp" if sc.type == socket.SOCK_STREAM else "udp") + (
            "6" if sc.family == socket.AF_INET6 else "")
        pid = sc.pid
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except psutil.Error:
                names[pid] = "?"
            try:
                exes[pid] = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                exes[pid] = root_info.get(str(pid), {}).get("exe", "")
        c = Conn(
            proto=proto,
            laddr=sc.laddr.ip if sc.laddr else "",
            lport=sc.laddr.port if sc.laddr else 0,
            raddr=sc.raddr.ip if sc.raddr else "",
            rport=sc.raddr.port if sc.raddr else 0,
            status=sc.status if sc.status != psutil.CONN_NONE else "",
            pid=pid,
            process=names.get(pid, "") if pid else "",
        )
        c.exe = exes.get(pid, "") if pid else ""
        c.flags = assess(c, c.exe)
        c.verified = (not runs_scripts(c.exe)
                      and trust.packaged_and_clean([c.exe], c.flags))
        out.append(c)
    return out


class _Raw:
    """Conexión que llega del ayudante, con los atributos de las de psutil."""

    class _A:
        def __init__(self, v):
            self.ip, self.port = (v[0], v[1]) if v else ("", 0)

        def __bool__(self):
            return bool(self.ip)

    def __init__(self, d: dict):
        self.family, self.type, self.status, self.pid = d["family"], d["type"], d["status"], d["pid"]
        self.laddr = self._A(d["laddr"]) if d["laddr"] else None
        self.raddr = self._A(d["raddr"]) if d["raddr"] else None


def reverse_dns(addr: str, timeout: float = 2.0) -> str:
    """Nombre inverso de una IP. Hace una consulta DNS: solo bajo petición del usuario."""
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(addr)[0]
    except (OSError, UnicodeError):
        return ""
    finally:
        socket.setdefaulttimeout(old)
