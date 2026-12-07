#!/usr/bin/python3 -I
"""Ayudante con privilegios de Atalaya.

Se ejecuta como root mediante pkexec, instalado en /usr/local/libexec/atalaya/ (propiedad
de root: si se ejecutara desde la carpeta del usuario, cualquier programa con su cuenta
podría modificarlo y heredar root).

Reglas:
- SOLO LEE. No escribe, no borra, no mata procesos, no ejecuta órdenes que le pasen.
- Lista cerrada de operaciones (OPS) y de rutas legibles (READ_PATHS). Nada de secretos:
  no lee /etc/shadow (solo dice qué cuentas tienen la contraseña VACÍA), ni claves
  privadas, ni contraseñas de wifi.
- Protocolo: una petición JSON por línea en stdin, una respuesta JSON por línea en
  stdout. Termina cuando se cierra stdin (al cerrar Atalaya).
- Autónomo: solo biblioteca estándar (y psutil si está instalado en el sistema), para
  poder copiarlo solo.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import stat
import subprocess
import sys

VERSION = 1
MAX_FILE = 1024 * 1024
MAX_OUTPUT = 8 * 1024 * 1024

# Rutas exactas o carpetas (terminadas en /) que se pueden leer o listar. Son las de
# arranque automático y configuración que el usuario normal no puede ver.
READ_PATHS = (
    "/etc/sudoers", "/etc/sudoers.d/", "/etc/crontab", "/etc/cron.d/", "/etc/cron.hourly/",
    "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
    "/var/spool/at/", "/etc/systemd/system/", "/etc/systemd/user/", "/etc/xdg/autostart/",
    "/etc/udev/rules.d/", "/etc/pam.d/", "/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc",
    "/etc/environment", "/etc/ld.so.preload", "/etc/pacman.d/hooks/", "/etc/apt/apt.conf.d/",
    "/etc/NetworkManager/dispatcher.d/", "/etc/update-motd.d/", "/etc/init.d/", "/etc/rc.local",
    "/etc/modules-load.d/", "/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2",
    "/root/.bashrc", "/root/.bash_profile", "/root/.profile", "/root/.zshrc", "/root/.ssh/",
)
# Dentro de esas carpetas, nunca: claves privadas.
DENY = re.compile(r"/root/\.ssh/(id_|.*key)(?!s)")


def allowed(path: str) -> str:
    """Ruta real si se puede leer; si no, lanza PermissionError."""
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        raise PermissionError("ruta no válida")
    real = os.path.realpath(path)
    for p in (path, real):
        ok = any(p == a.rstrip("/") or (a.endswith("/") and p.startswith(a)) for a in READ_PATHS)
        if not ok or DENY.search(p):
            raise PermissionError(f"ruta no permitida: {path}")
    return real


def op_ping(_arg):
    return {"uid": os.geteuid(), "version": VERSION}


def op_read_file(path):
    real = allowed(path)
    st = os.stat(real)
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("no es un fichero")
    with open(real, "rb") as fh:
        return fh.read(MAX_FILE).decode("utf-8", errors="replace")


def op_list_dir(path):
    real = allowed(path.rstrip("/") + "/")
    out = []
    for name in sorted(os.listdir(real))[:5000]:
        full = os.path.join(path.rstrip("/"), name)
        try:
            st = os.lstat(os.path.join(real, name))
        except OSError:
            continue
        out.append({"name": name, "path": full, "file": stat.S_ISREG(st.st_mode),
                    "dir": stat.S_ISDIR(st.st_mode), "link": stat.S_ISLNK(st.st_mode)})
    return out


_INJECT = (b"LD_PRELOAD=", b"LD_AUDIT=")


def _proc_inject(pid: int) -> dict:
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            env = fh.read(256 * 1024).split(b"\0")
    except OSError:
        return {}
    out = {}
    for item in env:
        for pre in _INJECT:
            if item.startswith(pre):
                out[pre[:-1].decode()] = item[len(pre):].decode("utf-8", "replace")
    return out


def op_proc_info(_arg):
    """Ejecutable real y variables de inyección de cada proceso (nunca el entorno entero)."""
    out = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        pid = int(d)
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = ""
        out[d] = {"exe": exe, "inject": _proc_inject(pid)}
    return out


def op_proc_details(pid):
    import psutil
    pid = int(pid)
    p = psutil.Process(pid)

    def safe(fn, default):
        try:
            return fn()
        except (psutil.Error, OSError):
            return default

    maps = safe(lambda: p.memory_maps(grouped=True), [])
    return {
        "exe": safe(lambda: os.readlink(f"/proc/{pid}/exe"), ""),
        "cwd": safe(p.cwd, ""),
        "open_files": [f.path for f in safe(p.open_files, [])][:2000],
        "connections": [[list(c.laddr) if c.laddr else [], list(c.raddr) if c.raddr else [], c.status]
                        for c in safe(lambda: p.net_connections("inet"), [])],
        "libraries": sorted({m.path for m in maps if m.path.startswith("/")}),
        "threads": safe(p.num_threads, 0),
        "environ_count": len(safe(p.environ, {})),
        "inject": _proc_inject(pid),
    }


def op_net(_arg):
    import psutil
    out = []
    for c in psutil.net_connections(kind="inet"):
        out.append({"family": int(c.family), "type": int(c.type),
                    "laddr": list(c.laddr) if c.laddr else [], "raddr": list(c.raddr) if c.raddr else [],
                    "status": c.status, "pid": c.pid})
    return out


def op_empty_passwords(_arg):
    """Solo los NOMBRES de las cuentas con la contraseña vacía. Nunca devuelve hashes."""
    names = []
    with open("/etc/shadow", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split(":")
            if len(parts) > 1 and parts[1] == "":
                names.append(parts[0])
    return names


def op_hidden_pids(_arg):
    with open("/proc/sys/kernel/pid_max") as fh:
        pid_max = int(fh.read())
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
    listed = {int(d) for d in os.listdir("/proc") if d.isdigit()}
    out = []
    for pid in suspects:
        if pid in listed:
            continue
        try:
            with open(f"/proc/{pid}/status") as fh:
                m = re.search(r"^Tgid:\s*(\d+)", fh.read(), re.M)
            if m and int(m.group(1)) != pid:
                continue
        except OSError:
            pass
        try:
            os.kill(pid, 0)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                continue
        out.append(pid)
    return out


def op_integrity(_arg):
    """Verificación de paquetes con la orden fija del gestor de la distribución."""
    if shutil.which("pacman"):
        cmd = ["pacman", "-Qkk"]
    elif shutil.which("rpm"):
        cmd = ["rpm", "-Va"]
    elif shutil.which("dpkg"):
        cmd = ["dpkg", "--verify"]
    else:
        return {"manager": None, "output": ""}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, check=False,
                       env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    return {"manager": cmd[0], "output": (r.stdout + r.stderr)[:MAX_OUTPUT]}


OPS = {
    "ping": op_ping, "read_file": op_read_file, "list_dir": op_list_dir,
    "proc_info": op_proc_info, "proc_details": op_proc_details, "net": op_net,
    "empty_passwords": op_empty_passwords, "hidden_pids": op_hidden_pids,
    "integrity": op_integrity,
}


def main() -> int:
    for line in sys.stdin:
        try:
            req = json.loads(line)
            rid, op = req.get("id"), req.get("op")
            fn = OPS.get(op)
            if fn is None:
                raise PermissionError(f"operación no permitida: {op!r}")
            resp = {"id": rid, "ok": True, "result": fn(req.get("arg"))}
        except Exception as exc:  # noqa: BLE001 - el error vuelve al cliente, el ayudante sigue
            resp = {"id": locals().get("rid"), "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
