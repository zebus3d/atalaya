"""Cliente del ayudante con privilegios (ver atalaya/helper.py).

`start()` pide la contraseña de administrador UNA vez (pkexec → diálogo de polkit del
escritorio), copia el ayudante a /usr/local/libexec/atalaya/ como root si no está o ha
cambiado, y lo deja corriendo hasta que se cierra Atalaya. Después, `call(op, arg)` le
pide datos. Si no está activo, `active()` es False y cada servicio sigue como antes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

INSTALL_PATH = "/usr/local/libexec/atalaya/atalaya-helper"
SOURCE = Path(__file__).resolve().parent.parent / "helper.py"

# Se ejecuta como root. Las rutas van como argumentos ($1, $2), nunca dentro del texto.
_BOOTSTRAP = (
    'set -e; '
    'if ! cmp -s "$1" "$2"; then install -D -o root -g root -m 0755 "$1" "$2"; fi; '
    'exec "$3" -I "$2"'
)


class HelperError(RuntimeError):
    pass


class _Client:
    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()
        self.next_id = 0

    def active(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> None:
        if self.active():
            return
        pkexec = shutil.which("pkexec")
        if not pkexec:
            raise HelperError("Falta pkexec (polkit). Instálalo para poder usar el modo administrador.")
        python = shutil.which("python3", path="/usr/bin:/bin") or "/usr/bin/python3"
        if not SOURCE.is_file():
            raise HelperError(f"No encuentro el ayudante en {SOURCE}.")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LD_", "PYTHON"))}
        self.proc = subprocess.Popen(
            [pkexec, "/bin/sh", "-c", _BOOTSTRAP, "sh", str(SOURCE), INSTALL_PATH, python],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=env)
        try:
            info = self.call("ping")  # bloquea hasta que el usuario escribe la contraseña
        except HelperError:
            err = ""
            try:
                self.proc.wait(timeout=5)
                if self.proc.stderr:
                    err = self.proc.stderr.read().strip()
            except subprocess.TimeoutExpired:
                self.proc.kill()
            code = self.proc.returncode
            self.proc = None
            if code in (126, 127) or "dismissed" in err.lower() or "not authorized" in err.lower():
                raise HelperError("No se ha concedido el permiso (contraseña cancelada o incorrecta).") from None
            raise HelperError(f"No se pudo arrancar el ayudante. {err[:300]}") from None
        if info.get("uid") != 0:
            self.stop()
            raise HelperError("El ayudante no se está ejecutando como root.")

    def call(self, op: str, arg=None):
        with self.lock:
            proc = self.proc
            if proc is None or proc.poll() is not None or proc.stdin is None or proc.stdout is None:
                raise HelperError("El modo administrador no está activo.")
            self.next_id += 1
            try:
                proc.stdin.write(json.dumps({"id": self.next_id, "op": op, "arg": arg}) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
            except (OSError, ValueError) as exc:
                raise HelperError(f"Se perdió la conexión con el ayudante: {exc}") from exc
        if not line:
            raise HelperError("El ayudante se ha cerrado.")
        resp = json.loads(line)
        if not resp.get("ok"):
            msg = resp.get("error", "error desconocido")
            if msg.startswith("PermissionError"):
                raise PermissionError(msg)
            raise HelperError(msg)
        return resp.get("result")

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                pass


_client = _Client()


def active() -> bool:
    return _client.active()


def has_root() -> bool:
    """¿Se puede ver todo? (Atalaya como root, o el ayudante activo)."""
    return os.geteuid() == 0 or active()


def start() -> None:
    _client.start()


def stop() -> None:
    _client.stop()


def call(op: str, arg=None):
    return _client.call(op, arg)


def try_call(op: str, arg=None, default=None):
    """Como call, pero devuelve `default` si el ayudante no está o falla."""
    if not active():
        return default
    try:
        return call(op, arg)
    except (HelperError, PermissionError, ValueError):
        return default
