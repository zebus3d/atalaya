"""«¿De qué suele ser este puerto?»: catálogo de puertos conocidos en un Linux de escritorio.

Es una pista, no una prueba: cualquier programa puede escuchar en cualquier puerto. Por eso
se dice siempre «suele ser».
"""

from __future__ import annotations

# Puerto → (nombre corto, explicación para principiantes). Si el uso cambia entre TCP y UDP,
# la clave es (puerto, "tcp"|"udp") y tiene prioridad sobre la del puerto solo.
PORTS: dict[int | tuple[int, str], tuple[str, str]] = {
    # Básicos de internet
    20: ("FTP (datos)", "Transferencia de ficheros por FTP, un protocolo antiguo y sin cifrar."),
    21: ("FTP", "Servidor de ficheros FTP, un protocolo antiguo y sin cifrar."),
    22: ("SSH", "Acceso remoto por terminal (SSH)."),
    23: ("Telnet", "Acceso remoto antiguo y sin cifrar. Hoy casi nunca debería estar abierto."),
    25: ("SMTP", "Envío de correo entre servidores."),
    53: ("DNS", "Resolución de nombres de dominio."),
    67: ("DHCP (servidor)", "Reparto automático de direcciones IP en la red."),
    68: ("DHCP (cliente)", "Tu equipo pidiendo una dirección IP al router."),
    69: ("TFTP", "Transferencia de ficheros simple, usada para arrancar equipos por red."),
    80: ("HTTP", "Servidor web sin cifrar."),
    110: ("POP3", "Descarga de correo."),
    123: ("NTP", "Sincronización de la hora."),
    137: ("NetBIOS (nombres)", "Compartir archivos de Windows (Samba): búsqueda de nombres."),
    138: ("NetBIOS (datagramas)", "Compartir archivos de Windows (Samba)."),
    139: ("NetBIOS / Samba", "Compartir archivos e impresoras con equipos Windows."),
    143: ("IMAP", "Acceso al correo."),
    161: ("SNMP", "Supervisión de equipos de red."),
    389: ("LDAP", "Directorio de usuarios de empresa."),
    443: ("HTTPS", "Servidor web cifrado."),
    445: ("SMB / Samba", "Compartir archivos e impresoras con equipos Windows."),
    465: ("SMTPS", "Envío de correo cifrado."),
    500: ("IPsec (IKE)", "Establecimiento de VPN IPsec."),
    514: ("Syslog", "Envío de registros (logs) a otro equipo."),
    515: ("LPD", "Impresión por red antigua."),
    546: ("DHCPv6 (cliente)", "Tu equipo pidiendo una dirección IPv6."),
    547: ("DHCPv6 (servidor)", "Reparto de direcciones IPv6."),
    548: ("AFP", "Compartir archivos de Apple."),
    587: ("SMTP (envío)", "Envío de correo desde un programa de correo."),
    631: ("CUPS / IPP", "El servicio de impresión. Abierto a la red, comparte tus impresoras."),
    853: ("DNS sobre TLS", "Resolución de nombres cifrada."),
    873: ("rsync", "Copias y sincronización de ficheros."),
    993: ("IMAPS", "Acceso al correo cifrado."),
    995: ("POP3S", "Descarga de correo cifrada."),
    1194: ("OpenVPN", "VPN OpenVPN."),
    1716: ("KDE Connect", "Enlaza el móvil con el escritorio (notificaciones, archivos, portapapeles)."),
    1900: ("SSDP / UPnP", "Descubrimiento de dispositivos en la red (TV, routers, impresoras)."),
    2049: ("NFS", "Carpetas compartidas por red entre equipos Linux."),
    3000: ("Servidor de desarrollo", "Puerto típico de servidores web de desarrollo (Node, Grafana…)."),
    3128: ("Proxy (Squid)", "Proxy web."),
    3306: ("MySQL / MariaDB", "Base de datos."),
    3389: ("RDP", "Escritorio remoto (Windows, xrdp, KRdp de KDE)."),
    3478: ("STUN / TURN", "Ayuda a las videollamadas a atravesar el router."),
    4070: ("Spotify Connect", "Control de Spotify desde otros dispositivos."),
    5000: ("Servidor de desarrollo", "Puerto típico de servidores de desarrollo (Flask) o AirPlay."),
    5037: ("ADB", "Puente de depuración de Android."),
    5353: ("mDNS / Avahi", "Descubre equipos e impresoras de tu red por nombre (.local)."),
    5355: ("LLMNR", "Resolución de nombres en la red local de systemd-resolved, al estilo de "
                    "Windows. En casa casi nunca hace falta."),
    5432: ("PostgreSQL", "Base de datos."),
    5900: ("VNC", "Escritorio remoto VNC."),
    5901: ("VNC", "Escritorio remoto VNC (segunda pantalla)."),
    6379: ("Redis", "Base de datos en memoria."),
    6881: ("BitTorrent", "Puerto típico de clientes de torrent."),
    6889: ("BitTorrent", "Puerto típico de clientes de torrent."),
    7680: ("Optimización de entrega", "Reparto de actualizaciones entre equipos Windows."),
    8000: ("Servidor web alternativo", "Servidores de desarrollo (python -m http.server, Django…)."),
    8080: ("Servidor web alternativo", "Proxies y servidores de desarrollo."),
    8384: ("Syncthing (web)", "Panel web de Syncthing."),
    8443: ("HTTPS alternativo", "Servidor web cifrado alternativo."),
    8888: ("Jupyter", "Puerto típico de Jupyter Notebook."),
    9090: ("Cockpit / Prometheus", "Panel web de administración o de métricas."),
    9100: ("Impresora (RAW)", "Impresión directa a impresoras de red."),
    11434: ("Ollama", "Servidor de modelos de IA locales de Ollama."),
    17500: ("Dropbox LAN sync", "Dropbox sincronizando con otros equipos de tu red."),
    21027: ("Syncthing (descubrimiento)", "Syncthing buscando otros equipos en tu red."),
    22000: ("Syncthing", "Sincronización de ficheros de Syncthing."),
    24800: ("Barrier / Synergy", "Compartir teclado y ratón entre equipos."),
    27036: ("Steam", "Steam Remote Play / transferencias en red local."),
    32400: ("Plex", "Servidor multimedia Plex."),
    51413: ("Transmission", "Puerto típico del cliente de torrent Transmission."),
    51820: ("WireGuard", "VPN WireGuard."),
    # P2P eMule / aMule
    (4662, "tcp"): ("eMule / aMule", "Conexiones de otros usuarios de eMule (red eD2k). Abierto "
                                     "da «ID alta»."),
    (4672, "udp"): ("eMule / aMule", "Búsquedas y red Kad de eMule."),
    (4665, "udp"): ("eMule / aMule", "Búsquedas globales en servidores de eMule."),
    4711: ("aMule (web)", "Interfaz web de aMule."),
    4712: ("aMule (control remoto)", "Control remoto de aMule (amulecmd, amulegui)."),
}


def lookup(port: int, proto: str = "") -> tuple[str, str] | None:
    """(nombre, explicación) del uso habitual de `port`, o None si no es conocido."""
    proto = proto.lower()
    if proto.startswith("tcp"):
        proto = "tcp"
    elif proto.startswith("udp"):
        proto = "udp"
    if proto and (port, proto) in PORTS:
        return PORTS[(port, proto)]
    if port in PORTS:
        return PORTS[port]
    for key, value in PORTS.items():  # mismo puerto con el otro protocolo
        if isinstance(key, tuple) and key[0] == port:
            return value
    return None


def hint(port: int, proto: str = "") -> str:
    """Frase lista para mostrar: «Suele ser LLMNR: …», o "" si no es conocido."""
    found = lookup(port, proto)
    return f"Suele ser {found[0]}: {found[1]}" if found else ""
