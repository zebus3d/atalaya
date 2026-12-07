"""Persistencia (el «Autoruns» de Atalaya): todo lo que arranca solo en Linux.

Cada escáner devuelve `AutorunEntry`. Aquí solo se LEE; desactivar o detener algo, a
petición del usuario, está en `control.py`.
Lo que no se puede leer sin root (cron de otros usuarios, /root, sudoers.d) se apunta
en `Scan.denied` para que la interfaz lo diga, en vez de callarlo.
"""

from __future__ import annotations

import fnmatch
import getpass
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import describe, pkgowner, privileged, trust
from .findings import Flag, Severity, worst
from .paths import is_writable_exec_location

HOME = Path.home()


@dataclass
class AutorunEntry:
    category: str
    name: str
    command: str
    location: str
    enabled: bool = True
    flags: list[Flag] = field(default_factory=list)
    description: str = ""          # la propia (Description=, Comment=), si la hay
    verified: bool | None = None   # None = se calcula en scan_all

    @property
    def severity(self) -> Severity:
        return worst(self.flags)

    @property
    def key(self) -> str:
        """Identidad para la lista de confianza: si cambia la orden, deja de coincidir."""
        return f"autorun|{self.category}|{self.name}|{self.command}"

    @property
    def hideable(self) -> bool:
        return trust.hideable(bool(self.verified), self.key, self.flags)

    def summary(self) -> str:
        return describe.one_line(self.name, self.executable, self.description)

    @property
    def executable(self) -> str:
        return command_executable(self.command)


@dataclass
class Scan:
    entries: list[AutorunEntry] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)


# --- Heurísticas sobre órdenes ------------------------------------------------------

# Patrones que aparecen en droppers y shells inversas. Cada uno con su explicación.
_SUSPICIOUS_CMD: list[tuple[re.Pattern[str], Severity, str]] = [
    (re.compile(r"\b(curl|wget|fetch)\b[^|;]*\|\s*(ba|z|da)?sh\b"), Severity.HIGH,
     "Descarga algo de internet y lo ejecuta directamente (curl|sh)."),
    (re.compile(r"/dev/(tcp|udp)/"), Severity.HIGH,
     "Usa /dev/tcp: forma clásica de abrir una shell inversa con bash."),
    (re.compile(r"\bbase64\s+(-d|--decode)\b"), Severity.HIGH,
     "Decodifica base64 al vuelo: suele esconder la orden real."),
    (re.compile(r"\b(nc|ncat|netcat|socat)\b.*\s-(e|c)\b"), Severity.HIGH,
     "netcat/socat con -e/-c: ejecuta una shell para quien se conecte."),
    (re.compile(r"\b(python[0-9.]*|perl|ruby|php)\s+-[a-zA-Z]*[ec]\s"), Severity.MEDIUM,
     "Ejecuta código en línea con un intérprete."),
    (re.compile(r"\beval\b"), Severity.LOW, "Usa eval."),
    (re.compile(r"\bLD_PRELOAD="), Severity.HIGH, "Fuerza LD_PRELOAD: inyecta una librería."),
    (re.compile(r"\bchmod\s+[+0-7]*[sx]"), Severity.LOW, "Da permisos de ejecución o SUID."),
    (re.compile(r"\b(nohup|setsid|disown)\b"), Severity.LOW,
     "Se separa de la terminal para seguir corriendo en segundo plano."),
    (re.compile(r"\b(xmrig|minerd|cpuminer|stratum\+tcp)\b", re.I), Severity.HIGH,
     "Referencia a un minero de criptomonedas."),
]


def command_flags(command: str) -> list[Flag]:
    flags = [Flag(sev, why) for rx, sev, why in _SUSPICIOUS_CMD if rx.search(command)]
    exe = command_executable(command)
    if exe and is_writable_exec_location(exe):
        flags.append(Flag(Severity.HIGH, f"Ejecuta algo desde una carpeta temporal: {exe}"))
    elif exe and exe.startswith("/") and not Path(exe).exists():
        flags.append(Flag(Severity.LOW, f"El ejecutable no existe: {exe}"))
    elif exe and pkgowner.is_packaged(exe) is False and not exe.startswith(str(HOME)):
        flags.append(Flag(Severity.LOW, "El ejecutable no pertenece a ningún paquete."))
    return flags


_SYSTEMD_PREFIX = re.compile(r"^[-@:+!]+")


def command_executable(command: str) -> str:
    """Primer elemento de una orden, resuelto en el PATH si no es absoluto."""
    try:
        parts = shlex.split(command, comments=False)
    except ValueError:
        parts = command.split()
    while parts and ("=" in parts[0] and not parts[0].startswith("/")):  # VAR=x orden
        parts = parts[1:]
    if parts and parts[0] in ("env", "nice", "ionice", "nohup", "setsid", "exec"):
        parts = parts[1:]
    if not parts:
        return ""
    first = _SYSTEMD_PREFIX.sub("", parts[0])
    if first.startswith("/"):
        return first
    return shutil.which(first) or ""


def file_flags(path: Path) -> list[Flag]:
    """Pistas sobre el propio fichero de configuración que provoca el arranque."""
    flags: list[Flag] = []
    try:
        st = path.stat()
    except OSError:
        return flags
    if st.st_mode & 0o002:
        flags.append(Flag(Severity.HIGH, "Cualquier usuario puede modificar este fichero."))
    if str(path).startswith("/usr/") and pkgowner.is_packaged(str(path)) is False:
        flags.append(Flag(Severity.MEDIUM,
                          "Está en /usr pero ningún paquete lo instaló."))
    return flags


# Ficheros que solo conocemos por el ayudante de administrador (sin root, is_file()
# devuelve False porque no se puede ni hacer stat dentro de una carpeta protegida).
_helper_files: set[str] = set()


def _read(path: Path, denied: list[str]) -> str | None:
    try:
        return path.read_text(errors="replace")
    except PermissionError:
        if privileged.active():
            try:
                return privileged.call("read_file", str(path))
            except privileged.HelperError as exc:
                if "FileNotFoundError" in str(exc):
                    return None  # no existe: no es «sin permiso»
            except PermissionError:
                pass
        denied.append(str(path))
        return None
    except OSError:
        return None


def _listdir(path: Path, denied: list[str], pattern: str = "*") -> list[Path]:
    """Contenido de una carpeta que casa con `pattern`.

    Con os.scandir y no con Path.glob: desde Python 3.13 glob se calla los errores de
    permiso y una carpeta protegida parecería vacía.
    """
    try:
        with os.scandir(path) as it:
            names = [e.name for e in it]
    except PermissionError:
        listing = privileged.try_call("list_dir", str(path))
        if listing is None:
            denied.append(str(path))
            return []
        names = []
        for item in listing:
            names.append(item["name"])
            if item.get("file"):
                _helper_files.add(item["path"])
    except OSError:
        return []
    return sorted(path / n for n in names if fnmatch.fnmatch(n, pattern))


def _isfile(path: Path) -> bool:
    return str(path) in _helper_files or path.is_file()


# --- systemd ------------------------------------------------------------------------

def _unit_exec_lines(text: str) -> list[str]:
    keys = ("ExecStart=", "ExecStartPre=", "ExecStartPost=", "ExecStop=", "ExecReload=")
    return [line.split("=", 1)[1].strip() for line in text.splitlines()
            if line.strip().startswith(keys) and line.split("=", 1)[1].strip()]


def scan_systemd(scan: Scan) -> None:
    roots = [
        (Path("/etc/systemd/system"), "systemd (sistema)"),
        (HOME / ".config/systemd/user", "systemd (usuario)"),
        (Path("/etc/systemd/user"), "systemd (usuario, global)"),
    ]
    seen: set[str] = set()
    for root, category in roots:
        if not root.is_dir():
            continue
        for wants in _listdir(root, scan.denied, "*.wants"):
            for link in _listdir(wants, scan.denied):
                unit = link.name
                key = f"{category}/{unit}"
                if key in seen:
                    continue
                seen.add(key)
                try:
                    target = link.resolve()
                except OSError:
                    target = link
                text = _read(target, scan.denied) or ""
                execs = _unit_exec_lines(text)
                command = " ; ".join(execs)
                entry = AutorunEntry(f"{category} · {wants.name.removesuffix('.wants')}",
                                     unit, command, str(target),
                                     description=describe.unit_description(text))
                for cmd in execs:
                    entry.flags.extend(command_flags(cmd))
                entry.flags.extend(file_flags(target))
                if not target.exists():
                    entry.flags.append(Flag(Severity.LOW, "Enlace a una unidad que ya no existe."))
                scan.entries.append(entry)
        # Unidades creadas a mano en /etc (no enlaces): las pone el admin... o un intruso.
        for unit in _listdir(root, scan.denied, "*.service"):
            if unit.is_symlink() or f"{category}/{unit.name}" in seen:
                continue
            text = _read(unit, scan.denied) or ""
            execs = _unit_exec_lines(text)
            entry = AutorunEntry(f"{category} · definida en /etc", unit.name,
                                 " ; ".join(execs), str(unit), enabled=False,
                                 description=describe.unit_description(text))
            for cmd in execs:
                entry.flags.extend(command_flags(cmd))
            entry.flags.extend(file_flags(unit))
            scan.entries.append(entry)


# --- XDG autostart ------------------------------------------------------------------

def parse_desktop(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
            continue
        if section == "[Desktop Entry]" and "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k.strip(), v.strip())
    return out


def scan_xdg(scan: Scan) -> None:
    dirs = [Path("/etc/xdg/autostart"), HOME / ".config/autostart"]
    for d in dirs:
        for f in _listdir(d, scan.denied, "*.desktop"):
            text = _read(f, scan.denied)
            if text is None:
                continue
            de = parse_desktop(text)
            enabled = de.get("Hidden", "false").lower() != "true" and \
                de.get("X-GNOME-Autostart-enabled", "true").lower() != "false"
            cmd = re.sub(r"%[fFuUdDnNickvm]", "", de.get("Exec", "")).strip()
            entry = AutorunEntry("Autostart de escritorio (XDG)", de.get("Name", f.name), cmd,
                                 str(f), enabled,
                                 description=de.get("Comment[es]") or de.get("Comment", "")
                                 or de.get("GenericName", ""))
            entry.flags.extend(command_flags(cmd))
            entry.flags.extend(file_flags(f))
            scan.entries.append(entry)


# --- cron ---------------------------------------------------------------------------

_CRON_ENV = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")


def parse_crontab(text: str, system: bool) -> list[str]:
    """Órdenes de un crontab. En los de sistema la 6ª columna es el usuario."""
    cmds = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or _CRON_ENV.match(line):
            continue
        if line.startswith("@"):
            parts = line.split(None, 2 if system else 1)
            cmds.append(parts[-1] if len(parts) > 1 else "")
            continue
        parts = line.split(None, 6 if system else 5)
        if len(parts) == (7 if system else 6):
            cmds.append(parts[-1])
    return cmds


def scan_cron(scan: Scan) -> None:
    files: list[tuple[Path, bool]] = [(Path("/etc/crontab"), True)]
    files += [(p, True) for p in _listdir(Path("/etc/cron.d"), scan.denied)]
    for spool in (Path("/var/spool/cron"), Path("/var/spool/cron/crontabs")):
        if spool.is_dir():
            files += [(p, False) for p in _listdir(spool, scan.denied) if _isfile(p)]
    for path, system in files:
        text = _read(path, scan.denied)
        if text is None:
            continue
        for cmd in parse_crontab(text, system):
            entry = AutorunEntry("cron", path.name, cmd, str(path))
            entry.flags.extend(command_flags(cmd))
            entry.flags.extend(file_flags(path))
            scan.entries.append(entry)
    # El crontab del usuario actual se puede leer con `crontab -l` aunque el spool no.
    if shutil.which("crontab"):
        try:
            out = subprocess.run(["crontab", "-l"], capture_output=True, text=True,
                                 timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            out = None
        if out and out.returncode == 0:
            for cmd in parse_crontab(out.stdout, False):
                if any(e.command == cmd and e.category == "cron" for e in scan.entries):
                    continue
                entry = AutorunEntry("cron", f"crontab de {getpass.getuser()}", cmd, "crontab -l")
                entry.flags.extend(command_flags(cmd))
                scan.entries.append(entry)
    for period in ("hourly", "daily", "weekly", "monthly"):
        for script in _listdir(Path(f"/etc/cron.{period}"), scan.denied):
            entry = AutorunEntry(f"cron.{period}", script.name, str(script), str(script))
            entry.flags.extend(_script_flags(script, scan.denied))
            entry.flags.extend(file_flags(script))
            scan.entries.append(entry)


def _script_flags(path: Path, denied: list[str]) -> list[Flag]:
    text = _read(path, denied) or ""
    flags: list[Flag] = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            for f in command_flags(s):
                if f.severity >= Severity.MEDIUM and f not in flags:
                    flags.append(Flag(f.severity, f"{f.reason}  →  {s[:160]}"))
    return flags


# --- Ficheros de arranque de la shell -----------------------------------------------

SHELL_FILES = [
    HOME / ".bashrc", HOME / ".bash_profile", HOME / ".bash_login", HOME / ".profile",
    HOME / ".zshrc", HOME / ".zprofile", HOME / ".zshenv", HOME / ".zlogin",
    HOME / ".config/fish/config.fish", HOME / ".xprofile", HOME / ".xinitrc",
    Path("/etc/profile"), Path("/etc/bash.bashrc"), Path("/etc/bashrc"),
    Path("/etc/zsh/zshrc"), Path("/etc/zsh/zprofile"), Path("/etc/environment"),
    Path("/root/.bashrc"), Path("/root/.bash_profile"), Path("/root/.profile"),
    Path("/root/.zshrc"),
]

_SHELL_EXTRA: list[tuple[re.Pattern[str], Severity, str]] = [
    (re.compile(r"^\s*alias\s+(sudo|su|ssh|passwd)="), Severity.HIGH,
     "Redefine sudo/su/ssh/passwd con un alias: técnica para robar contraseñas."),
    (re.compile(r"^\s*(sudo|su|ssh|passwd)\s*\(\)"), Severity.HIGH,
     "Redefine sudo/su/ssh/passwd como función."),
    (re.compile(r"PROMPT_COMMAND=.*(curl|wget|nc|/dev/tcp)"), Severity.HIGH,
     "PROMPT_COMMAND ejecuta red en cada orden."),
]


def shell_line_flags(line: str) -> list[Flag]:
    s = line.strip()
    if not s or s.startswith("#"):
        return []
    flags = [Flag(sev, why) for rx, sev, why in _SHELL_EXTRA if rx.search(s)]
    flags += [Flag(sev, why) for rx, sev, why in _SUSPICIOUS_CMD
              if sev >= Severity.MEDIUM and rx.search(s)]
    return flags


def scan_shell(scan: Scan) -> None:
    files = list(SHELL_FILES) + _listdir(Path("/etc/profile.d"), scan.denied)
    for path in files:
        if str(path).startswith("/root/"):
            # Sin permiso ni se puede saber si existen: se intenta leer (con el ayudante
            # si está activo) y, si no existe, se ignora sin contarlo como denegado.
            text = _read(path, []) if privileged.has_root() else None
        elif not path.is_file():
            continue
        else:
            text = _read(path, scan.denied)
        if text is None:
            continue
        entry = AutorunEntry("Inicio de la shell", path.name, "(se ejecuta al abrir una shell)",
                             str(path))
        for n, line in enumerate(text.splitlines(), 1):
            for f in shell_line_flags(line):
                entry.flags.append(Flag(f.severity, f"Línea {n}: {f.reason}  →  {line.strip()[:160]}"))
        entry.flags.extend(file_flags(path))
        scan.entries.append(entry)


# --- Precarga del enlazador, módulos del kernel, udev, PAM, hooks -------------------

def scan_preload(scan: Scan) -> None:
    path = Path("/etc/ld.so.preload")
    text = _read(path, scan.denied)
    if text:
        for lib in (x.strip() for x in text.splitlines()):
            if lib and not lib.startswith("#"):
                scan.entries.append(AutorunEntry(
                    "Precarga del enlazador", Path(lib).name, lib, str(path),
                    flags=[Flag(Severity.HIGH,
                                "/etc/ld.so.preload carga esta librería en TODOS los procesos. "
                                "Casi nunca es legítimo: es como se esconden muchos rootkits.")]))
    if os.environ.get("LD_PRELOAD"):
        scan.entries.append(AutorunEntry(
            "Precarga del enlazador", "LD_PRELOAD (entorno de Atalaya)",
            os.environ["LD_PRELOAD"], "entorno",
            flags=[Flag(Severity.MEDIUM, "Atalaya se ha lanzado con LD_PRELOAD definido.")]))


def module_taint(name: str) -> str:
    try:
        return Path(f"/sys/module/{name}/taint").read_text().strip()
    except OSError:
        return ""


_TAINT_REASON = {
    "O": "módulo de fuera del árbol del kernel",
    "E": "sin firmar",
    "P": "propietario",
    "F": "cargado a la fuerza",
}


def scan_modules(scan: Scan) -> None:
    text = _read(Path("/proc/modules"), scan.denied) or ""
    for line in text.splitlines():
        name = line.split(" ", 1)[0]
        taint = module_taint(name)
        entry = AutorunEntry("Módulos del kernel (cargados)", name, name, "/proc/modules",
                             verified=not taint)
        if taint:
            why = ", ".join(_TAINT_REASON.get(c, c) for c in taint)
            path = _modinfo_path(name)
            sev = Severity.LOW
            if "F" in taint:
                sev = Severity.MEDIUM
            if path and pkgowner.is_packaged(path) is False:
                sev = Severity.MEDIUM
                why += "; ningún paquete instaló el .ko"
            entry.verified = bool(path) and pkgowner.is_packaged(path) is True and "F" not in taint
            entry.command = path or name
            entry.flags.append(Flag(sev, f"Marca de contaminación «{taint}»: {why}."))
        scan.entries.append(entry)
    for conf_dir in (Path("/etc/modules-load.d"),):
        for conf in _listdir(conf_dir, scan.denied, "*.conf"):
            for mod in (_read(conf, scan.denied) or "").splitlines():
                mod = mod.strip()
                if mod and not mod.startswith(("#", ";")):
                    entry = AutorunEntry("Módulos del kernel (al arrancar)", mod, mod, str(conf))
                    entry.flags.extend(file_flags(conf))
                    scan.entries.append(entry)


def _modinfo_path(name: str) -> str:
    if not shutil.which("modinfo"):
        return ""
    try:
        out = subprocess.run(["modinfo", "-n", "--", name], capture_output=True, text=True,
                             timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    path = out.stdout.strip()
    return path if path.startswith("/") else ""


_UDEV_RUN = re.compile(r'RUN\{?[a-z]*\}?\s*\+?=\s*"([^"]+)"')


def scan_udev(scan: Scan) -> None:
    for rules in _listdir(Path("/etc/udev/rules.d"), scan.denied, "*.rules"):
        _udev_file(rules, scan)
    for rules in _listdir(Path("/usr/lib/udev/rules.d"), scan.denied, "*.rules"):
        if pkgowner.is_packaged(str(rules)) is False:
            _udev_file(rules, scan)


def _udev_file(rules: Path, scan: Scan) -> None:
    for n, line in enumerate((_read(rules, scan.denied) or "").splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for cmd in _UDEV_RUN.findall(line):
            entry = AutorunEntry("Reglas udev (RUN)", f"{rules.name}:{n}", cmd, str(rules))
            entry.flags.extend(command_flags(cmd))
            entry.flags.extend(file_flags(rules))
            scan.entries.append(entry)


def scan_pam(scan: Scan) -> None:
    for f in _listdir(Path("/etc/pam.d"), scan.denied):
        for n, line in enumerate((_read(f, scan.denied) or "").splitlines(), 1):
            s = line.strip()
            if s.startswith("#") or "pam_exec.so" not in s:
                continue
            cmd = s.split("pam_exec.so", 1)[1].strip()
            entry = AutorunEntry("PAM (pam_exec)", f"{f.name}:{n}", cmd, str(f),
                                 flags=[Flag(Severity.MEDIUM,
                                             "pam_exec ejecuta un programa en cada inicio de "
                                             "sesión: puede ver las contraseñas (expose_authtok).")])
            entry.flags.extend(command_flags(cmd.split()[-1] if cmd else ""))
            scan.entries.append(entry)
    for libdir in (Path("/usr/lib/security"), Path("/lib/x86_64-linux-gnu/security"),
                   Path("/usr/lib64/security")):
        for so in _listdir(libdir, scan.denied, "*.so"):
            if pkgowner.is_packaged(str(so)) is False:
                scan.entries.append(AutorunEntry(
                    "PAM (módulos)", so.name, str(so), str(libdir),
                    flags=[Flag(Severity.HIGH,
                                "Módulo PAM que no instaló ningún paquete: un PAM falso puede "
                                "registrar todas las contraseñas.")]))


def scan_hooks(scan: Scan) -> None:
    """Hooks de gestores de paquetes y del sistema: se ejecutan como root."""
    for d, category in ((Path("/etc/pacman.d/hooks"), "Hooks de pacman"),
                        (Path("/usr/share/libalpm/hooks"), "Hooks de pacman")):
        for hook in _listdir(d, scan.denied, "*.hook"):
            if d.parts[1] == "usr" and pkgowner.is_packaged(str(hook)) is not False:
                continue
            text = _read(hook, scan.denied) or ""
            m = re.search(r"^\s*Exec\s*=\s*(.+)$", text, re.M)
            cmd = m.group(1).strip() if m else ""
            entry = AutorunEntry(category, hook.name, cmd, str(hook))
            entry.flags.extend(command_flags(cmd))
            entry.flags.extend(file_flags(hook))
            scan.entries.append(entry)
    for conf in _listdir(Path("/etc/apt/apt.conf.d"), scan.denied):
        text = _read(conf, scan.denied) or ""
        for m in re.finditer(r"(Pre|Post)-Invoke[^{]*\{\s*\"([^\"]+)\"", text):
            entry = AutorunEntry("Hooks de APT", conf.name, m.group(2), str(conf))
            entry.flags.extend(command_flags(m.group(2)))
            scan.entries.append(entry)
    simple_dirs = [
        (Path("/etc/NetworkManager/dispatcher.d"), "NetworkManager dispatcher"),
        (Path("/etc/update-motd.d"), "Mensaje de bienvenida (motd)"),
        (Path("/etc/init.d"), "Scripts SysV (init.d)"),
    ]
    for d, category in simple_dirs:
        for script in _listdir(d, scan.denied):
            if _isfile(script):
                entry = AutorunEntry(category, script.name, str(script), str(script))
                entry.flags.extend(_script_flags(script, scan.denied))
                entry.flags.extend(file_flags(script))
                scan.entries.append(entry)
    rc = Path("/etc/rc.local")
    if _isfile(rc) or rc.exists():
        entry = AutorunEntry("rc.local", "rc.local", str(rc), str(rc))
        entry.flags.extend(_script_flags(rc, scan.denied))
        scan.entries.append(entry)


def scan_sudoers(scan: Scan) -> None:
    """Quién puede usar sudo, y sobre todo quién puede SIN contraseña."""
    files = [Path("/etc/sudoers")] + _listdir(Path("/etc/sudoers.d"), scan.denied)
    for f in files:
        text = _read(f, scan.denied)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith(("#", "Defaults")) or s.startswith(("@include", "#include")):
                continue
            if "=" not in s and "ALL" not in s:
                continue
            entry = AutorunEntry("Permisos de sudo", f"{f.name}:{n}", s, str(f),
                                 description="Quién puede ejecutar órdenes como administrador.")
            if "NOPASSWD" in s:
                entry.flags.append(Flag(Severity.MEDIUM,
                                        "Permite usar sudo SIN contraseña: cualquier programa que "
                                        "se ejecute con esa cuenta puede hacerse root."))
            entry.flags.extend(file_flags(f))
            scan.entries.append(entry)


def scan_ssh(scan: Scan) -> None:
    """Claves autorizadas: quien tenga la privada entra sin contraseña."""
    for ak in (HOME / ".ssh/authorized_keys", HOME / ".ssh/authorized_keys2",
               Path("/root/.ssh/authorized_keys")):
        if not ak.exists() and ak.parent != Path("/root/.ssh"):
            continue
        text = _read(ak, scan.denied)
        if text is None:
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            comment = parts[-1] if len(parts) >= 3 else "(sin comentario)"
            entry = AutorunEntry("Claves SSH autorizadas", comment, s[:120] + "…", str(ak),
                                 flags=[Flag(Severity.INFO,
                                             "Permite entrar por SSH a quien tenga la clave "
                                             "privada. Comprueba que la reconoces.")])
            if "command=" in s:
                entry.flags.append(Flag(Severity.MEDIUM, "La clave fuerza una orden (command=)."))
            scan.entries.append(entry)


SCANNERS: list[tuple[str, Callable[[Scan], None]]] = [
    ("systemd", scan_systemd),
    ("XDG autostart", scan_xdg),
    ("cron", scan_cron),
    ("shell", scan_shell),
    ("ld.so.preload", scan_preload),
    ("módulos del kernel", scan_modules),
    ("udev", scan_udev),
    ("PAM", scan_pam),
    ("hooks", scan_hooks),
    ("SSH", scan_ssh),
    ("sudo", scan_sudoers),
]


def _verify(e: AutorunEntry) -> bool:
    """Legítimo conocido: el fichero que lo arranca y lo que ejecuta son de paquetes."""
    location = e.location if e.location.startswith("/") else ""
    exes = [command_executable(c) for c in e.command.split(" ; ")] if e.command else []
    if e.category == "Inicio de la shell":
        exes = []  # no ejecuta nada: es el propio fichero
    return trust.packaged_and_clean([location, *exes], e.flags)


def scan_all(progress: Callable[[str], None] | None = None,
             only: Iterable[str] | None = None) -> Scan:
    """Ejecuta todos los escáneres. Un fallo en uno no tumba a los demás. Bloqueante."""
    pkgowner.load()
    scan = Scan()
    wanted = set(only) if only else None
    for name, fn in SCANNERS:
        if wanted and name not in wanted:
            continue
        if progress:
            progress(name)
        try:
            fn(scan)
        except Exception as exc:  # noqa: BLE001 - se informa como hallazgo, no se calla
            scan.entries.append(AutorunEntry(
                "Error de Atalaya", name, repr(exc), "",
                flags=[Flag(Severity.LOW, f"El escáner «{name}» falló: {exc!r}")]))
    for e in scan.entries:
        e.flags = list(dict.fromkeys(e.flags))  # sin avisos repetidos
        if e.verified is None:
            e.verified = _verify(e)
    scan.denied = sorted(set(scan.denied))
    return scan
