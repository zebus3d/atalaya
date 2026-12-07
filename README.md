# Atalaya

Auditoría de seguridad para Linux con interfaz gráfica (Python + PySide6), pensada para
que **cualquiera** pueda revisar su equipo en busca de actividad sospechosa o maliciosa.

Reúne en una sola herramienta lo más útil de las utilidades de Sysinternals para Windows,
adaptado a cómo funciona Linux:

| En Windows | En Atalaya | Qué hace |
|---|---|---|
| Process Explorer | **Procesos** | Árbol de procesos con CPU, memoria y VRAM (estilo htop), qué es cada uno, avisos, detalles (ficheros abiertos, librerías, conexiones), pausar/cerrar (también los de root, con contraseña) |
| TCPView | **Red** | Conexiones y puertos en vivo, filtro exacto por puerto (`netstat -tunap \| grep`), DNS inverso, resalta las nuevas |
| Autoruns | **Autoarranque** | systemd, autostart del escritorio, cron, ficheros de la shell, `ld.so.preload`, módulos del kernel, udev, PAM, hooks de pacman/APT, NetworkManager, init.d, claves SSH |
| Strings | **Analizar fichero → Cadenas** | Texto ASCII y UTF-16 de un binario, con las «interesantes» marcadas (URLs, IPs, órdenes de shell, credenciales, minería…) |
| Sigcheck + VirusTotal | **Analizar fichero → VirusTotal** | Consulta por SHA-256 (no envía el fichero) y, con confirmación, subida del fichero |
| Ghidra (lo básico) | **Analizar fichero → Qué puede hacer / Código** | Traduce las funciones del sistema que usa un programa a frases («se conecta a la red», «carga módulos en el kernel»…), detecta UPX/cifrado; ensamblador por función (objdump) y pseudocódigo C con el decompilador de Ghidra si instalas `rizin` + `rz-ghidra` |
| — | **Resumen** | Un botón «Analizar mi equipo» y un veredicto en una frase |
| — | **Auditoría** | Cuentas con UID 0, SUID de root fuera de sitio, procesos ocultos (rootkits), kernel contaminado, cortafuegos, puertos expuestos, SSH, intentos de acceso fallidos, permisos de `/etc`, **fallos de seguridad conocidos en tus paquetes** (como arch-audit/debsecan, en Arch, Debian, Ubuntu, Fedora, openSUSE y Void), actualizaciones pendientes, integridad de los paquetes |

## Pensado para principiantes

- **Semáforo**: OK · Revisar · Sospechoso · Peligro, con el porqué en lenguaje llano.
- **«¿Qué es esto?»** para cada proceso, servicio o módulo: diccionario propio en español
  de lo habitual en un escritorio Linux, la descripción del servicio, la del paquete que lo
  instaló y la página `man`.
- **«Ocultar lo legítimo conocido»** (activado por defecto): oculta lo que instaló un paquete
  oficial de tu distribución y no tiene avisos. El equivalente a «Hide Microsoft entries» de
  Autoruns. Lo marcado como Peligro no se oculta nunca.
- **Lista de confianza**: clic derecho → «Confiar en esto» para ocultar lo tuyo que ya conoces.
  Si cambia lo que ejecuta, vuelve a aparecer.
- Atalaya **no modifica nada por su cuenta**. Solo si se lo pides con el clic derecho
  (y tras confirmarlo): cerrar o pausar un proceso, detener o desactivar un servicio de
  systemd, y quitar un programa del arranque del escritorio. Todo se deshace con «Volver a
  activar». Para lo demás (cron, shell, módulos) te dice la orden exacta.

## Uso

```bash
./run.sh            # crea .venv la primera vez y arranca
./install.sh        # añade Atalaya al menú de aplicaciones (sin root)
./install.sh --uninstall
```

Requisitos: Python ≥ 3.10, `PySide6` y `psutil` (en Arch: `pacman -S pyside6 python-psutil`).

Sin root funciona, pero no ve el ejecutable de los procesos de otros usuarios ni algunos
ficheros del sistema. El botón **«Desbloquear con contraseña de administrador»** pide la
contraseña una vez (polkit) y arranca un **ayudante de solo lectura** con permisos de root
(`src/atalaya/helper.py`, instalado en `/usr/local/libexec/atalaya/` como propiedad de root).
La ventana sigue con tu usuario. El ayudante solo admite una lista cerrada de operaciones y de
rutas; nunca lee `/etc/shadow` (solo dice qué cuentas tienen la contraseña vacía) ni claves
privadas, y se cierra al salir de Atalaya.

### VirusTotal

Hace falta una clave gratuita (cuenta en virustotal.com → perfil → API key). Se pega en
**Ajustes** y se guarda en `~/.config/atalaya/virustotal.key` con permisos `0600`
(o en la variable `VT_API_KEY`). La API gratuita permite 4 consultas por minuto y 500 al día.

- **Consultar** envía solo la huella SHA-256: el fichero no sale del equipo.
- **Subir** envía el fichero completo y pide confirmación: los ficheros subidos quedan a
  disposición de los clientes de VirusTotal. No subas nada personal.

## Desarrollo

```bash
PYTHONPATH=src QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests
python3 -m atalaya --screenshot /tmp/x.png --page processes   # captura sin pantalla
```

Estructura: `src/atalaya/services/` es la lógica (sin Qt, con tests) y `src/atalaya/ui/` la
interfaz. Los hilos solo emiten señales; nunca tocan widgets. Log en
`~/.local/state/atalaya/atalaya.log`.

## Hoja de ruta (ideas)

- **Línea base y diferencias**: guardar una «foto» del sistema y avisar de lo que ha
  cambiado desde la última vez (servicios nuevos, puertos nuevos, binarios SUID nuevos).
- **Vigilancia en segundo plano** con notificación cuando aparezca un puerto a la escucha o
  un elemento de arranque nuevo.
- **Reglas YARA** sobre ficheros y sobre la memoria de un proceso.
- Integrar **ClamAV** si está instalado. rkhunter y chkrootkit no: buscan rootkits de hace
  años y dan muchos falsos positivos; mejor traer a Atalaya sus comprobaciones útiles,
  explicadas.
- Avisar cuando la versión de la distribución ya no recibe parches (Ubuntu 20.04, Leap 15.6…).
- Comprobar **extensiones del navegador**, `sudoers`, `/etc/hosts`, configuración DNS y
  certificados raíz añadidos.
- Revisar **Flatpak/Snap** (permisos excesivos) y contenedores.
- Empaquetado como AppImage.
