"""Comprobaciones del sistema (la pestaña «Auditoría»).

Cada comprobación es una función que devuelve una lista de `AuditFinding`. Las que
necesitan root lo dicen en vez de dar un falso «todo bien».
"""

from __future__ import annotations

import errno
import os
import re
import shutil
import socket
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import psutil

from . import pkgowner, ports, privileged, vulns
from .findings import AuditFinding, Severity
from .paths import is_writable_exec_location



def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str] | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


# --- Procesos ocultos -------------------------------------------------------------------

def hidden_pids(pid_max: int | None = None) -> list[int]:
    """PIDs que existen (kill 0 responde) pero no salen al listar /proc.

    Es el truco de muchos rootkits: esconder su entrada de /proc a `readdir`, pero el
    kernel sigue respondiendo a señales. Los hilos (TID) también responden y no se
    listan, así que se descartan comprobando su Tgid. Se repite la prueba para no
    marcar procesos que nacieron o murieron durante el barrido.
    """
    if pid_max is None:
        try:
            pid_max = int(Path("/proc/sys/kernel/pid_max").read_text())
        except (OSError, ValueError):
            pid_max = 4194304
    listed = {int(d) for d in os.listdir("/proc") if d.isdigit()}
    suspects = []
    for pid in range(1, pid_max + 1):
        if pid in listed:
            continue
        try:
            os.kill(pid, 0)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                continue
        suspects.append(pid)
    confirmed = []
    listed_now = {int(d) for d in os.listdir("/proc") if d.isdigit()}
    for pid in suspects:
        if pid in listed_now:
            continue
        try:
            status = Path(f"/proc/{pid}/status").read_text()
            tgid = int(re.search(r"^Tgid:\s*(\d+)", status, re.M).group(1))  # type: ignore[union-attr]
            if tgid != pid:
                continue  # es un hilo de otro proceso
        except (OSError, AttributeError, ValueError):
            pass
        try:
            os.kill(pid, 0)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                continue
        confirmed.append(pid)
    return confirmed


def check_hidden_processes() -> list[AuditFinding]:
    pids = privileged.try_call("hidden_pids")
    if pids is None:
        pids = hidden_pids()
    if not pids:
        return [AuditFinding("hidden", Severity.INFO, "No hay procesos ocultos",
                             "Todos los procesos que responden aparecen en /proc.")]
    return [AuditFinding("hidden", Severity.HIGH, f"Proceso oculto: PID {pid}",
                         "Existe para el kernel pero no aparece al listar /proc. Es la huella "
                         "típica de un rootkit. Investiga con un sistema arrancado desde USB.")
            for pid in pids]


# --- Cuentas ------------------------------------------------------------------------------

def check_accounts() -> list[AuditFinding]:
    out: list[AuditFinding] = []
    try:
        lines = Path("/etc/passwd").read_text().splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid, _gid, _gecos, _home, shell = parts[:7]
        if uid == "0" and name != "root":
            out.append(AuditFinding("accounts", Severity.HIGH, f"Otra cuenta con UID 0: {name}",
                                    "Tiene los mismos poderes que root. Casi nunca es legítimo."))
        if _pw == "":
            out.append(AuditFinding("accounts", Severity.HIGH, f"Cuenta sin contraseña: {name}",
                                    "El campo de contraseña de /etc/passwd está vacío."))
    empty = None
    if os.geteuid() == 0:
        try:
            empty = [ln.split(":")[0] for ln in Path("/etc/shadow").read_text().splitlines()
                     if len(ln.split(":")) > 1 and ln.split(":")[1] == ""]
        except OSError:
            pass
    else:
        empty = privileged.try_call("empty_passwords")
    if empty is not None:
        for name in empty:
            out.append(AuditFinding("accounts", Severity.HIGH, f"Cuenta sin contraseña: {name}",
                                    "Cualquiera puede entrar como este usuario."))
    else:
        out.append(AuditFinding("accounts", Severity.INFO,
                                "Contraseñas vacías: sin comprobar",
                                "Leer /etc/shadow requiere root."))
    if not any(f.severity > Severity.INFO for f in out):
        out.insert(0, AuditFinding("accounts", Severity.INFO, "Cuentas de usuario correctas",
                                "Solo root tiene UID 0."))
    return out


# --- SUID ----------------------------------------------------------------------------------

SUID_DIRS = ["/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/usr/local", "/opt",
             "/tmp", "/var/tmp", "/dev/shm", str(Path.home() / ".local")]


# Carpetas que se saltan: copias de sistemas ajenos (contenedores, flatpak) y cachés.
_SKIP_DIRS = {".cache", "node_modules", ".git", "containers", "flatpak", ".var"}


def find_suid(dirs: list[str] = SUID_DIRS, max_files: int = 400_000) -> list[tuple[str, int]]:
    """Ficheros SUID de root o SGID de root: los únicos que dan privilegios de root.

    Un SUID cuyo dueño es un usuario normal solo da los permisos de ese usuario (los
    contenedores de podman sin root están llenos de ellos y no son un riesgo).
    """
    found: list[tuple[str, int]] = []
    seen = 0
    for top in dirs:
        for root, subdirs, files in os.walk(top, onerror=lambda e: None):
            # No bajar a montajes de red ni a cachés enormes del usuario.
            subdirs[:] = [d for d in subdirs if d not in _SKIP_DIRS]
            for f in files:
                seen += 1
                if seen > max_files:
                    return found
                p = os.path.join(root, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if (st.st_mode & stat.S_ISUID and st.st_uid == 0) or \
                        (st.st_mode & stat.S_ISGID and st.st_gid == 0):
                    found.append((p, st.st_mode))
    return found


def check_suid() -> list[AuditFinding]:
    out = []
    for path, mode in find_suid():
        kind = "SUID" if mode & stat.S_ISUID else "SGID"
        if is_writable_exec_location(path) or path.startswith("/home/"):
            out.append(AuditFinding("suid", Severity.HIGH, f"{kind} en sitio raro: {path}",
                                    "Un binario que se ejecuta con privilegios no debería estar "
                                    "en una carpeta temporal ni en /home: es una puerta trasera "
                                    "clásica para volver a ser root."))
        elif pkgowner.is_packaged(path) is False:
            out.append(AuditFinding("suid", Severity.MEDIUM, f"{kind} sin paquete: {path}",
                                    "Ningún paquete instaló este binario privilegiado. Si no lo "
                                    "compilaste tú, investígalo."))
    if not out:
        out.append(AuditFinding("suid", Severity.INFO, "Binarios SUID/SGID correctos",
                                "Todos los privilegiados son de paquetes y están en su sitio."))
    return out


# --- Kernel ---------------------------------------------------------------------------------

_TAINT_BITS = {
    0: "módulo propietario", 1: "módulo cargado a la fuerza", 4: "módulo descargado a la fuerza",
    7: "error del kernel (oops)", 9: "aviso del kernel", 12: "módulo fuera del árbol",
    13: "módulo sin firmar", 15: "kernel live-patched",
}


def check_kernel() -> list[AuditFinding]:
    out = []
    try:
        taint = int(Path("/proc/sys/kernel/tainted").read_text())
    except (OSError, ValueError):
        taint = 0
    if taint:
        reasons = [txt for bit, txt in _TAINT_BITS.items() if taint & (1 << bit)]
        sev = Severity.MEDIUM if taint & ((1 << 1) | (1 << 4)) else Severity.LOW
        out.append(AuditFinding("kernel", sev, f"Kernel «contaminado» ({taint})",
                                "Motivos: " + ", ".join(reasons or ["otros"]) + ". Con drivers "
                                "como NVIDIA es normal; un módulo cargado a la fuerza, no."))
    else:
        out.append(AuditFinding("kernel", Severity.INFO, "Kernel limpio",
                                "No se ha cargado ningún módulo raro."))
    try:
        lockdown = Path("/sys/kernel/security/lockdown").read_text().strip()
        mode = re.search(r"\[(\w+)\]", lockdown)
        out.append(AuditFinding("kernel", Severity.INFO,
                                f"Lockdown del kernel: {mode.group(1) if mode else lockdown}",
                                "«integrity» o «confidentiality» impiden que root modifique el "
                                "kernel en caliente."))
    except OSError:
        pass
    preload = Path("/etc/ld.so.preload")
    if preload.exists() and preload.read_text(errors="replace").strip():
        out.append(AuditFinding("kernel", Severity.HIGH, "/etc/ld.so.preload no está vacío",
                                "Fuerza una librería en todos los procesos. Ver Autoarranque."))
    return out


# --- Red y cortafuegos -----------------------------------------------------------------------

def check_firewall() -> list[AuditFinding]:
    active = []
    for svc in ("firewalld", "ufw", "nftables", "iptables"):
        r = _run(["systemctl", "is-active", svc], timeout=5)
        if r and r.stdout.strip() == "active":
            active.append(svc)
    if active:
        return [AuditFinding("firewall", Severity.INFO, "Cortafuegos activo: " + ", ".join(active),
                             "Hay un servicio de cortafuegos en marcha.")]
    return [AuditFinding("firewall", Severity.MEDIUM, "No se detecta ningún cortafuegos",
                         "Ni firewalld, ufw, nftables ni iptables están activos. En casa, detrás "
                         "del router, es habitual; en un portátil que usa wifis públicas, conviene "
                         "activar uno (p. ej. ufw o firewalld).")]


def check_exposed_ports() -> list[AuditFinding]:
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.Error:
        return out
    seen = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        if c.laddr.ip not in ("0.0.0.0", "::"):
            continue
        key = (c.laddr.port, c.pid)
        if key in seen:
            continue
        seen.add(key)
        try:
            name = psutil.Process(c.pid).name() if c.pid else "?"
        except psutil.Error:
            name = "?"
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        known = ports.lookup(c.laddr.port, proto)
        if name == "?" and known:
            name = known[0]
        detail = ("Cualquier equipo de tu red puede conectarse a este servicio. Si no "
                  "lo usas, desactívalo o bloquéalo en el cortafuegos.")
        if known:
            detail = ports.hint(c.laddr.port, proto) + " " + detail
        out.append(AuditFinding("ports", Severity.LOW, f"Puerto {c.laddr.port} abierto a la red ({name})",
                                detail))
    if not out:
        out.append(AuditFinding("ports", Severity.INFO, "Ningún servicio escucha hacia la red",
                                "Todo lo que escucha lo hace solo en este equipo."))
    return out


def check_sshd() -> list[AuditFinding]:
    r = _run(["systemctl", "is-active", "sshd"], timeout=5) or _run(
        ["systemctl", "is-active", "ssh"], timeout=5)
    if not r or r.stdout.strip() != "active":
        return [AuditFinding("ssh", Severity.INFO, "Servidor SSH apagado",
                             "Nadie puede entrar a este equipo por SSH.")]
    out = [AuditFinding("ssh", Severity.LOW, "Servidor SSH activo",
                        "Se puede entrar a este equipo por SSH. Si no lo necesitas, apágalo.")]
    conf = ""
    for p in [Path("/etc/ssh/sshd_config"), *sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))]:
        try:
            conf += p.read_text(errors="replace") + "\n"
        except OSError:
            pass

    def opt(name: str) -> str:
        m = re.search(rf"^\s*{name}\s+(\S+)", conf, re.M | re.I)
        return m.group(1).lower() if m else ""

    if opt("PermitRootLogin") == "yes":
        out.append(AuditFinding("ssh", Severity.MEDIUM, "SSH permite entrar como root",
                                "Pon «PermitRootLogin no» en /etc/ssh/sshd_config."))
    if opt("PasswordAuthentication") in ("yes", ""):
        out.append(AuditFinding("ssh", Severity.LOW, "SSH acepta contraseñas",
                                "Con claves (y «PasswordAuthentication no») no sirven los ataques "
                                "de fuerza bruta."))
    return out


def check_failed_logins() -> list[AuditFinding]:
    r = _run(["journalctl", "--no-pager", "-q", "--since", "-7d", "-g",
              "Failed password|authentication failure|Invalid user", "-o", "cat"], timeout=60)
    if r is None:
        return []
    if r.returncode not in (0, 1) or ("No journal files" in r.stderr):
        return [AuditFinding("logins", Severity.INFO, "Intentos de acceso: sin comprobar",
                             "No se pudo leer el journal (hace falta root o el grupo wheel/adm).")]
    lines = [x for x in r.stdout.splitlines() if x.strip()]
    if not lines:
        return [AuditFinding("logins", Severity.INFO, "Sin intentos de acceso fallidos (7 días)", "")]
    sev = Severity.MEDIUM if len(lines) > 20 else Severity.LOW
    sample = "\n".join(lines[-5:])
    return [AuditFinding("logins", sev, f"{len(lines)} intentos de acceso fallidos en 7 días",
                         "Puede ser una contraseña mal tecleada o alguien probando contraseñas.\n"
                         "Últimos:\n" + sample)]


def check_world_writable_etc() -> list[AuditFinding]:
    out = []
    for root, _dirs, files in os.walk("/etc", onerror=lambda e: None):
        for f in files:
            p = os.path.join(root, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                out.append(AuditFinding("etc", Severity.HIGH, f"Cualquiera puede modificar {p}",
                                        "Un fichero de configuración del sistema escribible por "
                                        "todos permite a cualquier programa tomar el control."))
    return out or [AuditFinding("etc", Severity.INFO, "Permisos de /etc correctos", "")]


def check_updates() -> list[AuditFinding]:
    mgr = pkgowner.detect_manager()
    if mgr == "pacman":
        r = _run(["checkupdates"], timeout=120)
        if r is None:
            return [AuditFinding("updates", Severity.INFO, "Actualizaciones: sin comprobar",
                                 "Instala pacman-contrib para poder comprobarlo (checkupdates).")]
        n = len([x for x in r.stdout.splitlines() if x.strip()])
    elif mgr == "dpkg":
        r = _run(["apt", "list", "--upgradable"], timeout=60)
        n = len([x for x in (r.stdout if r else "").splitlines() if "/" in x])
    elif mgr == "rpm" and shutil.which("dnf"):
        r = _run(["dnf", "-q", "check-update"], timeout=120)
        n = len([x for x in (r.stdout if r else "").splitlines() if x.strip()])
    elif shutil.which("zypper"):
        r = _run(["zypper", "--non-interactive", "--no-refresh", "list-updates"], timeout=120)
        n = len([x for x in (r.stdout if r else "").splitlines() if x.startswith("v ")])
    elif shutil.which("xbps-install"):
        r = _run(["xbps-install", "-Mun"], timeout=120)
        n = len([x for x in (r.stdout if r else "").splitlines() if x.strip()])
    else:
        return []
    if n == 0:
        return [AuditFinding("updates", Severity.INFO, "Sistema al día", "No hay actualizaciones.")]
    sev = Severity.MEDIUM if n > 50 else Severity.LOW
    return [AuditFinding("updates", sev, f"{n} paquetes por actualizar",
                         "Muchas actualizaciones cierran fallos de seguridad. Actualiza pronto.")]


def vuln_findings(rep: vulns.Report) -> list[AuditFinding]:
    """Traduce el informe de fallos a hallazgos que se entienden sin saber qué es un CVE."""
    if rep.error:
        return [AuditFinding("vulns", Severity.LOW if rep.detail != "none" else Severity.INFO,
                             "Fallos de seguridad: sin comprobar", rep.error)]
    out = []
    by_pkg: dict[str, list[vulns.Vuln]] = {}
    for v in rep.fixable:
        by_pkg.setdefault(v.package, []).append(v)
    for pkg, vs in sorted(by_pkg.items(), key=lambda kv: (-max(v.level for v in kv[1]), kv[0])):
        level = max(v.level for v in vs)
        ids = sorted({i for v in vs for i in v.ids})
        advs = sorted({v.advisory for v in vs if v.advisory})
        n = len(ids) or len(advs) or 1
        kinds = sorted({v.kind for v in vs if v.kind})
        parts = [f"Gravedad {vulns.LEVEL_TEXT[level]}."]
        if kinds:
            parts.append("Un atacante podría " + "; ".join(kinds) + ".")
        installed, fixed = vs[0].installed, max((v.fixed or "" for v in vs), key=len)
        if fixed and fixed != "(parche)":
            parts.append(f"Tienes {installed or 'una versión anterior'}; está arreglado en {fixed}.")
        if rep.upgrade_cmd:
            parts.append(f"Se arregla actualizando: {rep.upgrade_cmd}")
        refs = advs[:2] + ids[:4]
        if refs:
            parts.append("(" + ", ".join(refs) + (", …" if len(ids) > 4 else "") + ")")
        title = vs[0].title or f"{pkg}: {n} fallo{'s' if n > 1 else ''} de seguridad con arreglo"
        out.append(AuditFinding("vulns", Severity.MEDIUM if level >= 2 else Severity.LOW,
                                title, " ".join(parts)))
    unfixed = rep.unfixed
    if unfixed:
        pkgs: dict[str, tuple[int, int | None]] = {}
        for v in unfixed:
            lvl, year = pkgs.get(v.package, (0, None))
            y = vulns.cve_year(v.ids)
            pkgs[v.package] = (max(lvl, v.level), min(filter(None, (year, y)), default=None))
        top = sorted(pkgs.items(), key=lambda kv: (-kv[1][0], kv[0]))[:8]
        listed = ", ".join(f"{p} ({vulns.LEVEL_TEXT[lv]}{f', de {y}' if y else ''})"
                           for p, (lv, y) in top)
        out.append(AuditFinding(
            "vulns", Severity.INFO,
            f"{len(pkgs)} paquete{'s' if len(pkgs) > 1 else ''} con fallos conocidos sin arreglo publicado",
            f"No puedes hacer nada salvo mantener el sistema al día: aún no hay versión "
            f"corregida. {listed}{' y más' if len(pkgs) > 8 else ''}. "
            + " ".join(rep.notes)))
    elif rep.notes:
        out.append(AuditFinding("vulns", Severity.INFO, "Sobre los fallos de seguridad",
                                " ".join(rep.notes)))
    if not rep.fixable and rep.detail != "updates":
        out.insert(0, AuditFinding("vulns", Severity.INFO,
                                   "Ningún fallo de seguridad con arreglo pendiente",
                                   f"Todo lo que tiene arreglo ya lo tienes instalado. "
                                   f"Fuente: {rep.source}."))
    return out


def check_vulns() -> list[AuditFinding]:
    return vuln_findings(vulns.check())


def check_package_integrity() -> list[AuditFinding]:
    """Compara los ficheros instalados con lo que dice el paquete (lento: minutos)."""
    mgr = pkgowner.detect_manager()
    helper = privileged.try_call("integrity") if os.geteuid() != 0 else None
    if mgr == "pacman":
        r = None if helper else _run(["pacman", "-Qkk"], timeout=1800)
        rx = re.compile(r"^warning: ([^:]+): (/\S+) \((.+)\)")
        text = helper["output"] if helper else ((r.stdout + r.stderr) if r else "")
    elif mgr == "rpm":
        r = None if helper else _run(["rpm", "-Va"], timeout=1800)
        rx = re.compile(r"^(\S+)\s+\S?\s*(/\S+)()")
        text = helper["output"] if helper else (r.stdout if r else "")
    elif mgr == "dpkg":
        r = None if helper else _run(["dpkg", "--verify"], timeout=1800)
        rx = re.compile(r"^(\S+)\s+\S?\s*(/\S+)()")
        text = helper["output"] if helper else (r.stdout if r else "")
    else:
        return []
    out = []
    for line in text.splitlines():
        m = rx.match(line)
        if not m:
            continue
        path, why = m.group(2), m.group(3)
        if mgr == "pacman" and ("Permission denied" in why or "Modification time" in why):
            continue
        if not path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/")):
            continue  # en /etc cambiar la configuración es normal
        if mgr == "pacman" and "Size mismatch" not in why and "checksum" not in why.lower():
            continue
        out.append(AuditFinding("integrity", Severity.HIGH, f"Fichero del sistema modificado: {path}",
                                f"No coincide con el paquete ({why or m.group(1)}). Reinstala el "
                                "paquete y, si vuelve a pasar, investiga."))
    if not out:
        out.append(AuditFinding("integrity", Severity.INFO, "Binarios del sistema íntegros",
                                "Coinciden con lo que instaló el gestor de paquetes."
                                + ("" if privileged.has_root() else
                                   " (Sin root algunos ficheros no se pueden leer.)")))
    return out


@dataclass(frozen=True)
class Check:
    key: str
    title: str
    fn: Callable[[], list[AuditFinding]]
    slow: bool = False
    help: str = ""


CHECKS: list[Check] = [
    Check("accounts", "Cuentas de usuario", check_accounts,
          help="Cuentas con poderes de root o sin contraseña."),
    Check("kernel", "Kernel", check_kernel, help="Módulos raros y precarga de librerías."),
    Check("firewall", "Cortafuegos", check_firewall, help="¿Hay un cortafuegos activo?"),
    Check("ports", "Puertos abiertos", check_exposed_ports,
          help="Servicios que aceptan conexiones desde otros equipos."),
    Check("ssh", "Servidor SSH", check_sshd, help="Acceso remoto y su configuración."),
    Check("logins", "Intentos de acceso", check_failed_logins,
          help="Contraseñas fallidas en los últimos 7 días."),
    Check("etc", "Permisos de /etc", check_world_writable_etc,
          help="Configuración del sistema que cualquiera podría cambiar."),
    Check("suid", "Binarios privilegiados (SUID)", check_suid,
          help="Programas que se ejecutan como root aunque los lance un usuario."),
    Check("hidden", "Procesos ocultos (rootkits)", check_hidden_processes,
          help="Procesos que el kernel conoce pero se esconden del listado."),
    Check("vulns", "Fallos de seguridad conocidos", check_vulns,
          help="Programas instalados con fallos de seguridad publicados por tu distribución\n"
               "(como arch-audit o debsecan). Descarga la lista; no envía qué tienes."),
    Check("updates", "Actualizaciones pendientes", check_updates,
          help="Un sistema sin actualizar es la puerta de entrada más común."),
    Check("integrity", "Integridad de los paquetes", check_package_integrity, slow=True,
          help="Compara cada binario del sistema con el original (tarda varios minutos)."),
]


def run_check(check: Check) -> list[AuditFinding]:
    try:
        return check.fn()
    except Exception as exc:  # noqa: BLE001 - un fallo se enseña, no tumba la auditoría
        return [AuditFinding(check.key, Severity.LOW, f"La comprobación falló: {check.title}",
                             repr(exc))]
