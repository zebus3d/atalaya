"""Cambiar instrucciones de un binario y guardarlo como COPIA (el original no se toca).

Los cambios se guardan en una lista y se aplican sobre una copia de trabajo en la caché,
que es la que se desensambla y se dibuja: así se ve el efecto al momento. «Guardar como»
copia esa copia de trabajo donde diga el usuario.

Parches de saltos condicionales (x86 y x86-64):
- Corto  `7x rel8` (2 bytes)  · cercano `0F 8x rel32` (6 bytes).
- Invertir: el bit bajo del código de operación es la condición negada (je 74 ↔ jne 75).
- Saltar siempre: corto → `EB rel8`; cercano → `E9 rel32+1` + `90` (jmp ocupa 5).
- No saltar nunca: tantos `90` (nop) como bytes tenía.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .paths import cache_dir

# Condición de cada salto, en llano (también para explicar las instrucciones).
JCC_ES = {
    "jo": "hay desbordamiento", "jno": "no hay desbordamiento",
    "jb": "es menor (sin signo)", "jc": "hay acarreo", "jnae": "es menor (sin signo)",
    "jae": "es mayor o igual (sin signo)", "jnb": "es mayor o igual (sin signo)", "jnc": "no hay acarreo",
    "je": "son iguales", "jz": "el resultado es cero",
    "jne": "NO son iguales", "jnz": "el resultado NO es cero",
    "jbe": "es menor o igual (sin signo)", "jna": "es menor o igual (sin signo)",
    "ja": "es mayor (sin signo)", "jnbe": "es mayor (sin signo)",
    "js": "es negativo", "jns": "no es negativo",
    "jp": "paridad par", "jpe": "paridad par", "jnp": "paridad impar", "jpo": "paridad impar",
    "jl": "es menor", "jnge": "es menor", "jge": "es mayor o igual", "jnl": "es mayor o igual",
    "jle": "es menor o igual", "jng": "es menor o igual", "jg": "es mayor", "jnle": "es mayor",
}
X86 = ("x86-64", "x86 (32 bits)")


class PatchError(ValueError):
    pass


@dataclass
class Patch:
    addr: int        # dirección en el programa
    offset: int      # posición en el fichero
    old: bytes
    new: bytes
    what: str        # descripción en llano


def jcc_kind(raw: bytes) -> str | None:
    """'short' | 'near' si los bytes son un salto condicional x86, si no None."""
    if len(raw) == 2 and 0x70 <= raw[0] <= 0x7F:
        return "short"
    if len(raw) == 6 and raw[0] == 0x0F and 0x80 <= raw[1] <= 0x8F:
        return "near"
    return None


def invert(raw: bytes) -> bytes:
    k = jcc_kind(raw)
    if k == "short":
        return bytes([raw[0] ^ 1]) + raw[1:]
    if k == "near":
        return raw[:1] + bytes([raw[1] ^ 1]) + raw[2:]
    raise PatchError("No es un salto condicional que se pueda invertir.")


def always(raw: bytes) -> bytes:
    k = jcc_kind(raw)
    if k == "short":
        return b"\xEB" + raw[1:]
    if k == "near":
        rel = int.from_bytes(raw[2:6], "little", signed=True) + 1
        return b"\xE9" + rel.to_bytes(4, "little", signed=True) + b"\x90"
    raise PatchError("No es un salto condicional.")


def never(raw: bytes) -> bytes:
    return b"\x90" * len(raw)


def parse_hex(text: str) -> bytes:
    clean = "".join(text.split()).replace("0x", "")
    if len(clean) % 2:
        raise PatchError("Falta un dígito: cada byte son dos cifras hexadecimales (p. ej. 90).")
    try:
        return bytes.fromhex(clean)
    except ValueError as exc:
        raise PatchError("Solo se admiten cifras hexadecimales (0-9, a-f).") from exc


def preview(raw: bytes, bits: int = 64, addr: int = 0) -> str:
    """Qué instrucciones son estos bytes (objdump en modo «binario suelto»)."""
    if not raw:
        return ""
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(raw)
        f.flush()
        arch = "i386:x86-64" if bits == 64 else "i386"
        r = subprocess.run(["objdump", "-D", "-b", "binary", "-m", arch, "-M", "intel",
                            f"--adjust-vma={addr:#x}", f.name],
                           capture_output=True, text=True, timeout=15, check=False,
                           env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    out = []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0].strip().endswith(":"):
            out.append(" ".join(parts[2:]).strip())
    return "\n".join(out)


class Session:
    """Los cambios hechos a un binario y su copia de trabajo."""

    def __init__(self, original: Path):
        self.original = original
        self.patches: list[Patch] = []
        key = hashlib.sha256(str(original).encode()).hexdigest()[:16]
        self.work = cache_dir() / "parches" / f"{key}-{original.name}"

    @property
    def path(self) -> Path:
        """El fichero a mostrar: la copia de trabajo si hay cambios, si no el original."""
        return self.work if self.patches else self.original

    def patch_at(self, addr: int) -> Patch | None:
        return next((p for p in self.patches if p.addr == addr), None)

    def add(self, addr: int, offset: int | None, old: bytes, new: bytes, what: str) -> None:
        if offset is None:
            raise PatchError("Esa dirección no está en el fichero (solo existe en memoria).")
        if len(new) != len(old):
            raise PatchError(f"La instrucción ocupa {len(old)} bytes y el cambio {len(new)}: tienen "
                             "que ocupar lo mismo para no pisar la instrucción siguiente. "
                             "Rellena con 90 (nop) si sobra sitio.")
        prev = self.patch_at(addr)
        if prev:  # se encadena sobre el cambio anterior: el «antes» es el del original
            self.patches.remove(prev)
            old = prev.old
            what = f"{prev.what} → {what}"
        if new != old:
            self.patches.append(Patch(addr, offset, old, new, what))
        self._write()

    def undo(self, addr: int | None = None) -> None:
        if not self.patches:
            return
        p = self.patch_at(addr) if addr is not None else self.patches[-1]
        if p:
            self.patches.remove(p)
        self._write()

    def _write(self) -> None:
        if not self.patches:
            return
        self.work.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.original, self.work)
        with open(self.work, "r+b") as f:
            for p in self.patches:
                f.seek(p.offset)
                f.write(p.new)

    def save_as(self, dest: Path) -> None:
        if not self.patches:
            raise PatchError("No hay cambios que guardar.")
        if dest.resolve() == self.original.resolve():
            raise PatchError("No se sobrescribe el original: elige otro nombre.")
        tmp = dest.with_name(dest.name + ".tmp-atalaya")
        shutil.copyfile(self.work, tmp)
        os.chmod(tmp, self.original.stat().st_mode & 0o777)
        os.replace(tmp, dest)
