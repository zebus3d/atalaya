"""Lo único que CAMBIA el sistema, y siempre porque el usuario lo pide desde el menú.

- Servicios de systemd: detener, desactivar y volver a activar. Para los del sistema,
  `systemctl` pide la contraseña con la ventana de polkit del escritorio (sin pkexec).
- Autostart de escritorio (XDG): desactivar con `Hidden=true`, como Preferencias del
  sistema. Si el .desktop es de /etc/xdg/autostart, se crea una copia en
  ~/.config/autostart que lo anula (así lo dice la especificación XDG); al reactivar,
  se borra esa copia.
- Procesos: mandar una señal; si es de otro usuario, con pkexec (pide la contraseña).

Todo es reversible: no se borra ningún fichero que no haya creado Atalaya.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

# Marca de las copias que crea Atalaya para anular un autostart de /etc.
MARK = "X-Atalaya-Override=true"
_UNIT = re.compile(r"^[\w@.:\\-]+\.(service|socket|timer|path|target|mount)$")


@dataclass
class Result:
    ok: bool
    message: str


# --- systemd ----------------------------------------------------------------------

def systemd_scope(category: str) -> str | None:
    """'system', 'user', 'global' (usuario, para todos) o None si no es de systemd."""
    if not category.startswith("systemd"):
        return None
    if category.startswith("systemd (usuario, global)"):
        return "global"
    if category.startswith("systemd (usuario"):
        return "user"
    return "system"


def systemd_command(unit: str, scope: str, verb: str) -> list[str]:
    """Orden de systemctl para `verb` (stop, disable, disable-now, enable, start)."""
    if not _UNIT.match(unit):
        raise ValueError(f"nombre de unidad no válido: {unit!r}")
    args = {"stop": ["stop"], "start": ["start"], "disable": ["disable"],
            "disable-now": ["disable", "--now"], "enable": ["enable"]}[verb]
    if scope == "user":
        return ["systemctl", "--user", *args, "--", unit]
    if scope == "global":
        # Activadas para todos los usuarios desde /etc: se cambian como root, y el
        # arranque/parada es del gestor de usuario de esta sesión.
        if verb in ("stop", "start"):
            return ["systemctl", "--user", *args, "--", unit]
        cmd = ["pkexec", "systemctl", "--global", args[0], "--", unit]
        return cmd
    return ["systemctl", *args, "--", unit]


def systemd(unit: str, scope: str, verb: str) -> Result:
    cmd = systemd_command(unit, scope, verb)
    extra: list[list[str]] = []
    if scope == "global" and verb == "disable-now":
        extra = [systemd_command(unit, scope, "stop")]
    for c in (cmd, *extra):
        if not shutil.which(c[0]):
            return Result(False, f"No se encuentra «{c[0]}».")
        try:
            r = subprocess.run(c, capture_output=True, text=True, timeout=120, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            return Result(False, str(exc))
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()
            if (r.returncode in (126, 127) and c[0] == "pkexec") or "authentication" in err.lower():
                return Result(False, "Cancelado: no se dio la contraseña de administrador.")
            return Result(False, err or f"systemctl terminó con el código {r.returncode}.")
    done = {"stop": "Detenido.", "start": "Arrancado.",
            "disable": "Ya no arrancará solo. Sigue en marcha hasta que lo detengas o reinicies.",
            "disable-now": "Detenido, y ya no arrancará solo.",
            "enable": "Vuelve a arrancar solo (desde el próximo arranque)."}[verb]
    return Result(True, done)


# --- Autostart XDG -----------------------------------------------------------------

def user_autostart_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "autostart"


def _set_key(text: str, key: str, value: str) -> str:
    """Pone `key=value` en [Desktop Entry], cambiándolo si ya está."""
    lines = text.splitlines()
    out, in_entry, done = [], False, False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            if in_entry and not done:
                out.append(f"{key}={value}")
                done = True
            in_entry = stripped == "[Desktop Entry]"
        elif in_entry and re.match(rf"^\s*{re.escape(key)}\s*=", line):
            if not done:
                out.append(f"{key}={value}")
                done = True
            continue
        out.append(line)
    if not done:
        if in_entry:
            out.append(f"{key}={value}")
        else:
            out = ["[Desktop Entry]", f"{key}={value}", *out]
    return "\n".join(out) + "\n"


def xdg_set_enabled(location: str, enabled: bool, user_dir: Path | None = None) -> Result:
    src = Path(location)
    user_dir = user_dir or user_autostart_dir()
    mine = src.parent.resolve() == user_dir.resolve() if user_dir.exists() else False
    target = src if mine else user_dir / src.name
    try:
        if mine:
            text = src.read_text(errors="replace")
            if enabled and MARK in text:
                src.unlink()  # copia que creó Atalaya para anular uno de /etc: fuera
            else:
                src.write_text(_set_key(text, "Hidden", "false" if enabled else "true"))
        elif enabled:
            if target.exists() and MARK in target.read_text(errors="replace"):
                target.unlink()
        else:
            if target.exists():
                return Result(False, f"Ya hay un {target} tuyo que manda sobre este: edítalo.")
            text = src.read_text(errors="replace")
            text = _set_key(_set_key(text, "Hidden", "true"), MARK.split("=")[0], "true")
            user_dir.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
    except OSError as exc:
        return Result(False, str(exc))
    return Result(True, "Vuelve a arrancar al iniciar sesión." if enabled else
                  "Ya no arrancará al iniciar sesión. Si está abierto, sigue hasta que lo cierres.")


# --- Procesos ---------------------------------------------------------------------

def signal_as_admin(pid: int, sig: int) -> Result:
    """Señal a un proceso de otro usuario o de root, con pkexec (pide la contraseña)."""
    if not shutil.which("pkexec"):
        return Result(False, "No está pkexec: no se puede pedir la contraseña de administrador.")
    try:
        r = subprocess.run(["pkexec", "kill", f"-{int(sig)}", str(int(pid))],
                           capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return Result(False, str(exc))
    if r.returncode in (126, 127):
        return Result(False, "Cancelado: no se dio la contraseña de administrador.")
    if r.returncode != 0:
        return Result(False, (r.stderr or r.stdout).strip() or "No se pudo.")
    return Result(True, "Hecho.")
