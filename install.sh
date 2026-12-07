#!/bin/sh
# Instala el lanzador de Atalaya para el usuario actual (menú de Plasma/GNOME…).
# No necesita root. Para quitarlo: ./install.sh --uninstall
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"

if [ "$1" = "--uninstall" ]; then
    rm -f "$APPS/atalaya.desktop" "$ICONS/atalaya.svg"
    echo "Lanzador de Atalaya eliminado."
    exit 0
fi

mkdir -p "$APPS" "$ICONS"
cp "$HERE/data/atalaya.svg" "$ICONS/atalaya.svg"
# La ruta va entre comillas por si la carpeta tiene espacios (Desktop Entry Spec).
sed "s|@RUN@|\"$HERE/run.sh\"|" "$HERE/data/atalaya.desktop.in" > "$APPS/atalaya.desktop"
chmod 644 "$APPS/atalaya.desktop"

command -v gtk-update-icon-cache >/dev/null 2>&1 && \
    gtk-update-icon-cache -q -t "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$APPS" 2>/dev/null || true
command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 >/dev/null 2>&1 || true
echo "Atalaya instalada en el menú de aplicaciones."
