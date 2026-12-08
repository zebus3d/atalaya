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
| Strings | **Analizar binario → Cadenas de texto** | Texto ASCII y UTF-16 de un binario, con las «interesantes» marcadas (URLs, IPs, órdenes de shell, credenciales, minería…) |
| Sigcheck + VirusTotal | **Analizar binario → Resumen** | Veredicto de VirusTotal por SHA-256 (no envía el fichero); sin clave, enlace al informe web. Con confirmación, subida del fichero |
| Ghidra / radare2 (lo básico) | **Analizar binario → Pseudocódigo y ensamblador** | **Grafo** de cada función (cajas y flechas, bucles marcados, textos que usa cada instrucción), ensamblador explicado en llano al pasar el ratón y pseudocódigo C con el decompilador de Ghidra (`rizin` + `rz-ghidra`, se instala con un botón) |
| Hiew / OllyDbg (parches) | **Analizar binario → Grafo, clic derecho** | Invertir un salto condicional, saltar siempre, no saltar nunca, anular con `nop` o editar los bytes en hexadecimal con vista previa. Se guarda como **copia**: el original no se toca |
| — | **Analizar binario → Qué puede hacer** | Traduce las funciones del sistema que usa un programa a frases («se conecta a la red», «carga módulos en el kernel»…), detecta UPX/cifrado |
| — | **Analizar binario → Código del script** | Si el fichero es un script (`.sh`, Python, Perl…, con o sin `#!`), lo detecta al cargarlo y enseña su código con colores (Pygments) y números de línea en lugar del ensamblador; en «Qué puede hacer», cada línea sospechosa lleva a su sitio en el código |
| arch-audit / debsecan | **Vulnerabilidades** | Paquetes instalados con fallos de seguridad publicados (CVE): gravedad, versión que lo arregla y enlaces a cada aviso. Arch, Debian, Ubuntu, Fedora, openSUSE y Void |
| — | **Resumen** | Un botón «Analizar mi equipo» y un veredicto en una frase |
| — | **Auditoría** | Cuentas con UID 0, SUID de root fuera de sitio, procesos ocultos (rootkits), kernel contaminado, cortafuegos, puertos expuestos, SSH, intentos de acceso fallidos, permisos de `/etc`, **fallos de seguridad conocidos en tus paquetes** (como arch-audit/debsecan, en Arch, Debian, Ubuntu, Fedora, openSUSE y Void), actualizaciones pendientes, integridad de los paquetes |

## Capturas

| | |
|---|---|
| ![Grafo de una función con un salto invertido](doc/capturas/grafo.png) | ![Vulnerabilidades de los paquetes instalados](doc/capturas/vulnerabilidades.png) |
| **Grafo y parches**: verde si la condición se cumple, rojo si no. El salto resaltado se ha invertido y queda pendiente de guardar como copia. | **Vulnerabilidades**: lo mismo que arch-audit, en una tabla con la explicación de cada fallo. |
| ![Cadenas interesantes de un binario](doc/capturas/cadenas.png) | ![Veredicto de VirusTotal](doc/capturas/virustotal.png) |
| **Cadenas de texto** (strings) con las interesantes marcadas. | **VirusTotal**: el veredicto sale en el resumen del fichero. |

Desde **Procesos**, **Red** o **Autoarranque**, clic derecho → **«Analizar este binario…»**
lleva cualquier programa a esta sección.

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

**Sin clave** también se puede: el resumen del fichero enlaza a su informe en virustotal.com
(solo con la huella). **Con clave** gratuita (cuenta en virustotal.com → perfil → API key), el
veredicto sale dentro de Atalaya cada vez que abres un fichero. La clave se pega en
**Ajustes** y se guarda en `~/.config/atalaya/virustotal.key` con permisos `0600`
(o en la variable `VT_API_KEY`). La API gratuita permite 4 consultas por minuto y 500 al día.

Cada usuario usa **su propia clave**: una clave gratuita incrustada en la aplicación sería
de todos (500 consultas al día para todos los usuarios juntos), cualquiera podría sacarla, y
las condiciones de VirusTotal no permiten usar la API gratuita así en un programa para otros.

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

### Grafo y parches

El grafo se construye con `objdump` (ya instalado en casi cualquier Linux) y se coloca con
Graphviz (`dot`) si está; si no, con un colocado propio. No hace falta rizin para ver el
grafo ni para parchear; rizin solo da el pseudocódigo y «Buscar todas las funciones» en
programas sin nombres de función. Los parches de saltos son para x86 y x86-64; la edición
en hexadecimal vale para cualquier arquitectura. Nada de esto ejecuta el programa.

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
