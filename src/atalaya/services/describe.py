"""«¿Qué es esto?»: una descripción en lenguaje llano de un proceso, servicio o módulo.

Orden de las fuentes (la primera que dé algo, gana; se juntan las útiles):
1. Diccionario propio en español de lo más habitual en un Linux de escritorio.
2. La descripción del propio elemento (Description= de systemd, Comment= del .desktop).
3. La descripción del paquete que lo instaló (pacman/dpkg/rpm).
4. El resumen de su página man (`whatis`).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

from . import pkgowner

# Nombre exacto o prefijo (terminado en «*») → explicación para principiantes.
KNOWN: dict[str, str] = {
    # Arranque y sistema base
    "systemd": "El gestor del sistema: arranca y vigila todos los demás servicios. Es el proceso 1.",
    "systemd-journald": "Guarda los registros (logs) del sistema.",
    "systemd-logind": "Gestiona las sesiones de usuario, el bloqueo y la suspensión.",
    "systemd-udevd": "Detecta el hardware que conectas (USB, discos, pantallas) y lo configura.",
    "systemd-resolved": "Resuelve nombres de dominio (DNS) para todo el sistema.",
    "systemd-networkd": "Configura la red (alternativa a NetworkManager).",
    "systemd-timesyncd": "Mantiene la hora del sistema sincronizada por internet.",
    "systemd-oomd": "Cierra programas si el sistema se queda sin memoria, para que no se congele.",
    "systemd-homed": "Gestiona carpetas personales cifradas o portátiles.",
    "systemd-userdbd": "Proporciona información de usuarios y grupos a otros programas.",
    "dbus*": "El «bus» por el que los programas del escritorio y del sistema se hablan entre sí.",
    "polkit*": "Decide qué programas pueden hacer tareas de administrador y pide la contraseña.",
    "agetty": "La pantalla de inicio de sesión en modo texto (Ctrl+Alt+F2…).",
    "login": "Inicio de sesión en una consola de texto.",
    "sudo": "Ejecuta una orden como administrador tras pedir tu contraseña.",
    "cron*": "Ejecuta tareas programadas a horas fijas.",
    "crond": "Ejecuta tareas programadas a horas fijas.",
    "atd": "Ejecuta tareas programadas una sola vez.",
    "rtkit-daemon": "Da prioridad de tiempo real al audio para que no se corte.",
    "accounts-daemon": "Informa al escritorio de las cuentas de usuario.",
    "udisksd": "Monta discos y memorias USB cuando los conectas.",
    "upowerd": "Informa del estado de la batería y la energía.",
    "power-profiles-daemon": "Cambia entre los modos de energía (ahorro, equilibrado, rendimiento).",
    "thermald": "Evita que el procesador se caliente demasiado.",
    "irqbalance": "Reparte las interrupciones del hardware entre los núcleos.",
    "fwupd": "Busca e instala actualizaciones de firmware (BIOS, SSD, periféricos).",
    "packagekitd": "Instala y actualiza programas desde las tiendas de aplicaciones.",
    "snapd": "Gestiona los paquetes Snap.",
    "flatpak*": "Gestiona aplicaciones Flatpak.",
    # Red
    "NetworkManager": "Conecta el equipo a la red (wifi, cable, VPN).",
    "wpa_supplicant": "Se encarga de autenticarse en las redes wifi.",
    "iwd": "Gestor de wifi (alternativa a wpa_supplicant).",
    "dhcpcd": "Pide al router una dirección IP.",
    "avahi-daemon": "Descubre impresoras y otros equipos en la red local (Bonjour/mDNS).",
    "cupsd": "El servicio de impresión.",
    "cups-browsed": "Busca impresoras compartidas en la red.",
    "sshd": "Servidor SSH: permite entrar a este equipo desde otro. Si no lo usas, puedes apagarlo.",
    "ssh": "Cliente SSH: conexión a otro equipo.",
    "ssh-agent": "Guarda tus claves SSH desbloqueadas durante la sesión.",
    "firewalld": "El cortafuegos: decide qué conexiones se permiten.",
    "ufw": "El cortafuegos sencillo de Ubuntu.",
    "chronyd": "Mantiene la hora sincronizada por internet.",
    "ntpd": "Mantiene la hora sincronizada por internet.",
    "bluetoothd": "El servicio de Bluetooth.",
    "ModemManager": "Gestiona módems 3G/4G/5G.",
    "smbd": "Comparte carpetas con equipos Windows (Samba).",
    "nmbd": "Hace visible el equipo en redes Windows (Samba).",
    "kdeconnectd": "KDE Connect: conecta el móvil con el escritorio. Abre puertos en la red local.",
    "tailscaled": "VPN Tailscale.",
    "dnsmasq": "Pequeño servidor DNS/DHCP, suele venir con libvirt o NetworkManager.",
    # Escritorio
    "Xorg": "El servidor gráfico X11: dibuja las ventanas.",
    "Xwayland": "Permite que los programas antiguos (X11) funcionen en Wayland.",
    "kwin_wayland": "El compositor de KDE: dibuja y gestiona las ventanas.",
    "kwin_x11": "El gestor de ventanas de KDE.",
    "plasmashell": "El escritorio de KDE: panel, menú, fondo y widgets.",
    "ksmserver": "Gestiona la sesión de KDE (abrir y cerrar sesión).",
    "kded6": "Servicios de fondo de KDE.",
    "kded5": "Servicios de fondo de KDE.",
    "kglobalaccel*": "Atajos de teclado globales de KDE.",
    "kwalletd*": "La cartera de KDE: guarda contraseñas de wifi, navegador, etc.",
    "baloo_file*": "Indexa tus ficheros para poder buscarlos rápido (KDE).",
    "krunner": "El lanzador de KDE (Alt+Espacio).",
    "sddm": "La pantalla de inicio de sesión gráfica de KDE.",
    "gdm*": "La pantalla de inicio de sesión gráfica de GNOME.",
    "lightdm": "Pantalla de inicio de sesión gráfica.",
    "gnome-shell": "El escritorio GNOME.",
    "gnome-keyring-daemon": "Guarda contraseñas y claves (GNOME).",
    "gvfsd*": "Acceso a discos de red, móviles y la papelera desde el gestor de archivos.",
    "tracker-miner*": "Indexa tus ficheros para poder buscarlos (GNOME).",
    "xdg-desktop-portal*": "Puente seguro entre las aplicaciones (Flatpak) y el escritorio.",
    "xdg-document-portal": "Da acceso a ficheros concretos a apps aisladas.",
    "xdg-permission-store": "Recuerda los permisos que das a las aplicaciones.",
    "at-spi*": "Accesibilidad: lectores de pantalla y similares.",
    "pipewire": "El sistema de sonido y de captura de pantalla.",
    "pipewire-pulse": "Compatibilidad de PipeWire con programas de PulseAudio.",
    "wireplumber": "Decide a qué altavoz o micrófono va cada sonido (PipeWire).",
    "pulseaudio": "Sistema de sonido (anterior a PipeWire).",
    "dconf-service": "Guarda los ajustes del escritorio.",
    "obexd": "Envío de ficheros por Bluetooth.",
    "geoclue": "Da la ubicación a las apps que la piden.",
    "colord": "Gestiona perfiles de color de pantallas e impresoras.",
    # Aplicaciones
    "zapzap": "ZapZap: cliente de WhatsApp para el escritorio (WhatsApp Web en su propia ventana).",
    "ZapZap": "ZapZap: cliente de WhatsApp para el escritorio (WhatsApp Web en su propia ventana).",
    "com.rtosta.zapzap*": "ZapZap: cliente de WhatsApp para el escritorio (WhatsApp Web en su "
                          "propia ventana).",
    # Kernel (hilos)
    "kthreadd": "Hilo del kernel que crea a los demás hilos del kernel.",
    "kworker*": "Hilo de trabajo del kernel. Es normal ver muchos.",
    "ksoftirqd*": "Hilo del kernel que atiende interrupciones de software.",
    "migration*": "Hilo del kernel que mueve tareas entre núcleos.",
    "rcu_*": "Hilo del kernel de sincronización interna (RCU).",
    "idle_inject*": "Hilo del kernel para controlar la temperatura.",
    "cpuhp*": "Hilo del kernel para encender/apagar núcleos.",
    "kswapd*": "Hilo del kernel que libera memoria (swap).",
    "kcompactd*": "Hilo del kernel que reorganiza la memoria.",
    "khugepaged": "Hilo del kernel que optimiza la memoria (páginas grandes).",
    "jbd2*": "Hilo del kernel del diario del sistema de ficheros ext4.",
    "btrfs-*": "Hilo del kernel del sistema de ficheros btrfs.",
    "irq/*": "Hilo del kernel que atiende una interrupción de hardware.",
    "nvidia*": "Hilo o servicio del driver de NVIDIA.",
    "watchdogd": "Vigila que el sistema no se cuelgue.",
    "oom_reaper": "Hilo del kernel que libera memoria de procesos cerrados por falta de RAM.",
    "kauditd": "Hilo del kernel de auditoría.",
    "khungtaskd": "Hilo del kernel que detecta tareas colgadas.",
    "zswap*": "Hilo del kernel de compresión de memoria.",
}

# Lanzadores genéricos: su descripción («The GNU Bourne Again shell») no dice nada de
# lo que se está lanzando, así que no se usan para describir.
INTERPRETERS = frozenset({"sh", "bash", "dash", "zsh", "fish", "python", "python3", "perl",
                          "ruby", "node", "env", "flatpak", "snap", "java", "sudo", "nice",
                          "systemd-run", "dbus-launch", "xdg-open", "busybox"})


def _is_interpreter(exe: str) -> bool:
    name = Path(exe).name
    return name in INTERPRETERS or re.fullmatch(r"python3?\.\d+", name) is not None


# Nombres de servicio de systemd → nombre del proceso equivalente.
_UNIT_SUFFIX = re.compile(r"(@.*)?\.(service|socket|timer|path|target|mount)$")


def known(name: str) -> str:
    if not name:
        return ""
    base = _UNIT_SUFFIX.sub("", name)
    for key in (name, base):
        if key in KNOWN:
            return KNOWN[key]
    for key, text in KNOWN.items():
        if key.endswith("*") and (name.startswith(key[:-1]) or base.startswith(key[:-1])):
            return text
    return ""


@lru_cache(maxsize=2048)
def whatis(name: str) -> str:
    if not name or not shutil.which("whatis") or not re.fullmatch(r"[\w.+-]+", name):
        return ""
    try:
        out = subprocess.run(["whatis", "-l", "--", name], capture_output=True, text=True,
                             timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in out.stdout.splitlines():
        if " - " in line and re.match(r"\S+ \((1|8)\w*\)", line):
            return line.split(" - ", 1)[1].strip()
    return ""


@lru_cache(maxsize=512)
def kernel_module(name: str) -> str:
    if not shutil.which("modinfo") or not re.fullmatch(r"[\w-]+", name):
        return ""
    try:
        out = subprocess.run(["modinfo", "-F", "description", "--", name], capture_output=True,
                             text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip().splitlines()[0] if out.stdout.strip() else ""


def describe(name: str = "", exe: str = "", own: str = "") -> list[tuple[str, str]]:
    """Lista de (fuente, texto). `own` es la descripción propia del elemento, si la hay."""
    out: list[tuple[str, str]] = []
    exe = exe.removesuffix(" (deleted)")
    if exe and _is_interpreter(exe):
        exe = ""
    text = known(name) or known(Path(exe).name if exe else "")
    if text:
        out.append(("Atalaya", text))
    if own:
        out.append(("Descripción del propio servicio", own))
    pkg = pkgowner.package_of(exe) if exe else None
    if pkg:
        d = pkgowner.description(pkg)
        out.append((f"Paquete «{pkg}»", d or "(sin descripción)"))
    man = whatis(Path(exe).name if exe else name)
    if man and man not in {t for _, t in out}:
        out.append(("Manual (man)", man))
    return out


def one_line(name: str = "", exe: str = "", own: str = "") -> str:
    """La mejor descripción corta, para una columna de tabla."""
    exe = exe.removesuffix(" (deleted)")
    if exe and _is_interpreter(exe):
        exe = ""
    text = known(name) or own or (known(Path(exe).name) if exe else "")
    if text:
        return text
    pkg = pkgowner.package_of(exe) if exe else None
    if pkg:
        return pkgowner.description(pkg)
    return ""


def unit_description(text: str) -> str:
    m = re.search(r"^\s*Description\s*=\s*(.+)$", text, re.M)
    return m.group(1).strip() if m else ""
