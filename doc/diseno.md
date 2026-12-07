# Diseño de la interfaz de Atalaya

Fuente de verdad: `src/atalaya/ui/theme.py` (tokens) y el test `Contrast` de
`tests/test_services.py`, que falla si un color baja de 4,5:1 (WCAG 2.2 AA).

## Tipografía
- Tamaños en **puntos**, no en píxeles: así siguen la escala de fuentes del escritorio.
- Escala (razón ≈ 1,2): 9,5 · **10,5 (base)** · 12 · 16,5 · 19,5 pt.
- Textos de ayuda y paneles de detalle limitados a ~860 px (~90 caracteres por línea),
  con interlineado del 125 % en el HTML (Qt lo aplica más abierto que un navegador).
- Una etiqueta con ajuste de línea y ancho máximo va dentro de `common.readable()`: con
  solo `setMaximumWidth`, Qt calcula el alto para el ancho de la ventana y corta la última
  línea.
- Números de las tablas alineados a la derecha.

## Color (contraste medido)
| Token | Valor | Contraste |
|---|---|---|
| TEXT sobre SURFACE | `#e6e8ee` / `#1f2229` | 13,0:1 |
| MUTED sobre SURFACE | `#a7aebb` | 7,1:1 |
| Blanco sobre ACCENT_FILL (botones) | `#3a68c9` | 5,3:1 |
| CODE_COMMENT sobre SURFACE | `#949cad` | 5,8:1 |

`ACCENT` (`#4f8cff`) es solo para bordes, foco y barras: con texto blanco encima da 3,2:1.

Estados (texto): OK `#6fcf8c`, Revisar `#d9c34a`, Sospechoso `#f5a04f`, Peligro `#ff7570`.
Las filas marcadas llevan un tinte del mismo color con alfa 26 (Revisar) o 40 (resto);
con más alfa, el rojo sobre su propio tinte bajaba a 3,4:1.
