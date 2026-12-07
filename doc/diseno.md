# Diseño de la interfaz de Atalaya

Fuente de verdad: `src/atalaya/ui/theme.py` y el test `Contrast` de
`tests/test_services.py`, que falla si un color baja de 4,5:1 (WCAG 2.2 AA) en tema
claro u oscuro.

## Integración con el escritorio
- **Sin estilo propio**: no se fuerza Fusion ni se pintan fondos, bordes, botones o menús.
  Qt usa el estilo y la paleta del escritorio (Breeze en Plasma, con el esquema de color y
  el acento del usuario; en otros escritorios, el suyo o Fusion).
- La hoja QSS solo toca **etiquetas** (tamaño de títulos, texto secundario) y el aviso
  superior. Una regla QSS sobre un botón, tabla o casilla hace que Qt deje de dibujarlo
  con el estilo nativo: no añadir reglas así.
- Barra lateral: `QListWidget` con iconos del tema de iconos (`QIcon.fromTheme`, con
  nombres de reserva), como el panel de Dolphin o Preferencias del sistema.
- Si el usuario cambia de tema con Atalaya abierta, `MainWindow.changeEvent` vuelve a
  leer la paleta (`theme.init`) y a aplicar la hoja. Las filas ya pintadas toman el color
  nuevo en el siguiente refresco.

## Tipografía
- La fuente y su tamaño son los del escritorio. Los títulos se calculan en proporción
  (×1,45 título de página, ×1,7 veredicto del Resumen, ×1,2 encabezados del detalle).
- Textos de ayuda y paneles de detalle limitados a ~860 px (~90 caracteres por línea),
  con interlineado del 125 % en el HTML (Qt lo aplica más abierto que un navegador).
- Una etiqueta con ajuste de línea y ancho máximo va dentro de `common.readable()`: con
  solo `setMaximumWidth`, Qt calcula el alto para el ancho de la ventana y corta la última
  línea.
- Números de las tablas alineados a la derecha.

## Color
Lo único propio son los colores de estado, el resaltado de código y el texto secundario.
Se elige el juego según la luminancia del color de ventana de la paleta.

| Estado | Tema oscuro | Tema claro |
|---|---|---|
| OK | `#6fcf8c` | `#17672f` |
| Revisar | `#d9c34a` | `#6e5900` |
| Sospechoso | `#f5a04f` | `#954500` |
| Peligro | `#ff7570` | `#ad1f27` |

Medidos sobre Breeze Dark (`#141618`, `#1d1f22`, `#202326`) y Breeze (`#ffffff`,
`#f7f7f7`, `#eff0f1`). Las filas marcadas llevan un tinte del mismo color con alfa 26
(Revisar) o 40 (resto); con más alfa, el rojo sobre su propio tinte bajaba a 3,4:1.

El texto secundario (`theme.MUTED`) es el texto del tema mezclado al 68 % con el fondo, y
se sube hasta llegar a 4,5:1 si el esquema del usuario tiene poco contraste.
