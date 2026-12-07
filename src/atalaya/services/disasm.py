"""Desensamblado (objdump) y pseudocódigo C (rizin + rz-ghidra o radare2 + r2ghidra).

Ninguna de las dos cosas ejecuta el programa analizado: son analizadores externos que
leen el fichero. Se llaman con lista de argumentos, `--` antes de la ruta cuando la
herramienta lo admite, y con tiempo máximo.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

TIMEOUT_ASM = 60
TIMEOUT_DECOMPILE = 180
MAX_LINES = 20_000


class ToolMissing(RuntimeError):
    """Falta la herramienta externa; el mensaje dice cómo instalarla."""


def _run(cmd: list[str], timeout: int) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                             errors="replace", env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"La herramienta tardó más de {timeout} s y se ha cancelado.") from exc
    if out.returncode != 0 and not out.stdout.strip():
        raise RuntimeError(out.stderr.strip()[:500] or f"{cmd[0]} falló ({out.returncode}).")
    lines = out.stdout.splitlines()
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES] + [f"… (cortado: más de {MAX_LINES} líneas)"]
    return "\n".join(lines)


def install_hint(pkgs: str) -> str:
    if shutil.which("pacman"):
        return f"sudo pacman -S {pkgs}"
    if shutil.which("apt"):
        return f"sudo apt install {pkgs}"
    if shutil.which("dnf"):
        return f"sudo dnf install {pkgs}"
    return pkgs


# --- Ensamblador -----------------------------------------------------------------------

def has_objdump() -> bool:
    return shutil.which("objdump") is not None


def disassemble(path: str | Path, start: int | None = None, stop: int | None = None,
                intel: bool = True) -> str:
    """Ensamblador de [start, stop) o de todo el código si no se dan direcciones."""
    if not has_objdump():
        raise ToolMissing("Falta objdump. Instálalo con: " + install_hint("binutils"))
    cmd = ["objdump", "-d", "-C", "-w", "--no-show-raw-insn"]
    if intel:
        cmd += ["-M", "intel"]
    if start is not None:
        cmd.append(f"--start-address={start:#x}")
    if stop is not None and stop > (start or 0):
        cmd.append(f"--stop-address={stop:#x}")
    cmd.append(str(path))  # objdump no admite «--»; la ruta es absoluta (empieza por /)
    text = _run(cmd, TIMEOUT_ASM)
    # Quitar la cabecera repetitiva («fichero: formato…») que no aporta nada.
    text = re.sub(r"\A\s*\S+:\s+file format \S+\s*", "", text)
    return re.sub(r"^Disassembly of section (\S+):", r"; sección \1", text, flags=re.M).strip()


# --- Pseudocódigo ----------------------------------------------------------------------

def decompiler() -> str | None:
    """Qué decompilador hay: 'rizin', 'r2' o None. Ambos usan el motor de Ghidra."""
    if shutil.which("rizin") and _plugin_ok(["rizin", "-qc", "Lc", "--"], "ghidra"):
        return "rizin"
    if shutil.which("r2") and _plugin_ok(["r2", "-qc", "Lc", "--"], "ghidra"):
        return "r2"
    return None


def _plugin_ok(cmd: list[str], name: str) -> bool:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return name in (out.stdout + out.stderr).lower()


def decompile(path: str | Path, address: int) -> str:
    """Pseudocódigo C de la función que empieza en `address`."""
    tool = decompiler()
    if tool is None:
        raise ToolMissing(
            "Para ver pseudocódigo hace falta el decompilador de Ghidra para rizin.\n"
            "Instálalo con: " + install_hint("rizin rz-ghidra"))
    # Se analiza solo esa función (af) en vez de todo el binario (aaa): mucho más rápido.
    script = f"e scr.color=0; e asm.bytes=false; af @ {address:#x}; pdg @ {address:#x}"
    exe = "rizin" if tool == "rizin" else "r2"
    text = _run([exe, "-q", "-e", "bin.relocs.apply=true", "-c", script, "--", str(path)],
                TIMEOUT_DECOMPILE)
    if not text.strip():
        raise RuntimeError("El decompilador no devolvió nada para esa dirección.")
    return text
