"""Lector de ejecutables ELF y «¿qué puede hacer este programa?».

No ejecuta nada: lee las cabeceras, las secciones y las tablas de símbolos para saber
qué funciones del sistema usa el programa (y traducirlo a frases), qué librerías carga,
si está empaquetado o cifrado y qué funciones propias tiene (para desensamblarlas).

El fichero puede ser malware preparado para romper analizadores, así que cada
desplazamiento y cada tamaño se comprueban contra el tamaño real antes de leer
(nunca se confía en lo que dice la cabecera), y hay topes de cantidad.
"""

from __future__ import annotations

import math
import mmap
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Flag, Severity

MAX_SYMBOLS = 2_000_000
ENTROPY_SAMPLE = 16 * 1024 * 1024

MACHINES = {3: "x86 (32 bits)", 62: "x86-64", 40: "ARM (32 bits)", 183: "ARM64 (AArch64)",
            243: "RISC-V", 8: "MIPS", 20: "PowerPC", 21: "PowerPC 64", 22: "s390"}
TYPES = {1: "objeto reubicable (.o)", 2: "ejecutable", 3: "ejecutable o librería (PIE/.so)",
         4: "volcado de memoria (core)"}

SHT_SYMTAB, SHT_STRTAB, SHT_DYNAMIC, SHT_DYNSYM = 2, 3, 6, 11
SHF_EXECINSTR = 0x4
PT_DYNAMIC, PT_INTERP, PT_GNU_STACK = 2, 3, 0x6474E551
STT_FUNC = 2
DT_NEEDED = 1


class ElfError(ValueError):
    """El fichero no es un ELF válido o está corrupto."""


@dataclass
class Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int
    entropy: float = 0.0

    @property
    def executable(self) -> bool:
        return bool(self.flags & SHF_EXECINSTR)


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    type: int
    shndx: int

    @property
    def is_import(self) -> bool:
        return self.shndx == 0 and bool(self.name)

    @property
    def is_function(self) -> bool:
        return self.type == STT_FUNC and self.shndx != 0 and self.value != 0


@dataclass
class ElfInfo:
    bits: int
    little_endian: bool
    machine: str
    elf_type: str
    entry: int
    interpreter: str = ""
    needed: list[str] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    functions: list[Symbol] = field(default_factory=list)
    has_symtab: bool = False
    exec_stack: bool = False
    entropy: float = 0.0
    upx: bool = False
    go: bool = False
    # Segmentos cargados en memoria (PT_LOAD): (dirección virtual, posición en el fichero, tamaño)
    segments: list[tuple[int, int, int]] = field(default_factory=list)

    def file_offset(self, vaddr: int) -> int | None:
        """Posición en el fichero de una dirección del programa (para parchear)."""
        for va, off, size in self.segments:
            if va <= vaddr < va + size:
                return off + (vaddr - va)
        return None

    @property
    def static(self) -> bool:
        return not self.interpreter and not self.needed


class _Reader:
    def __init__(self, data, little: bool, bits: int):
        self.data = data
        self.size = len(data)
        self.e = "<" if little else ">"
        self.bits = bits

    def check(self, off: int, length: int) -> None:
        if off < 0 or length < 0 or off + length > self.size:
            raise ElfError("El fichero está truncado o tiene cabeceras incoherentes.")

    def unpack(self, fmt: str, off: int) -> tuple:
        fmt = self.e + fmt
        self.check(off, struct.calcsize(fmt))
        return struct.unpack_from(fmt, self.data, off)

    def cstr(self, off: int, limit: int = 4096) -> str:
        if off < 0 or off >= self.size:
            return ""
        end = self.data.find(b"\0", off, min(self.size, off + limit))
        if end < 0:
            end = min(self.size, off + limit)
        return bytes(self.data[off:end]).decode("utf-8", errors="replace")


def entropy(data) -> float:
    """Entropía de Shannon en bits por byte (0 = todo igual, 8 = aleatorio/cifrado)."""
    n = len(data)
    if not n:
        return 0.0
    sample = bytes(data[:ENTROPY_SAMPLE])
    n = len(sample)
    ent = 0.0
    for i in range(256):
        c = sample.count(i)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def is_elf(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def parse(path: str | Path) -> ElfInfo:
    with open(path, "rb") as fh:
        try:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError as exc:  # fichero vacío
            raise ElfError("El fichero está vacío.") from exc
        try:
            return parse_bytes(mm)
        finally:
            mm.close()


def parse_bytes(data) -> ElfInfo:
    if len(data) < 52 or bytes(data[:4]) != b"\x7fELF":
        raise ElfError("No es un ejecutable de Linux (formato ELF).")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ElfError("Cabecera ELF no válida.")
    bits = 64 if ei_class == 2 else 32
    r = _Reader(data, ei_data == 1, bits)
    if bits == 64:
        (e_type, e_machine, _v, e_entry, e_phoff, e_shoff, _f, _eh, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = r.unpack("HHIQQQIHHHHHH", 16)
    else:
        (e_type, e_machine, _v, e_entry, e_phoff, e_shoff, _f, _eh, e_phentsize, e_phnum,
         e_shentsize, e_shnum, e_shstrndx) = r.unpack("HHIIIIIHHHHHH", 16)
    info = ElfInfo(bits=bits, little_endian=ei_data == 1,
                   machine=MACHINES.get(e_machine, f"desconocida ({e_machine})"),
                   elf_type=TYPES.get(e_type, f"tipo {e_type}"), entry=e_entry)

    # --- Cabeceras de programa: intérprete y pila ejecutable
    ph_fmt = "IIQQQQQQ" if bits == 64 else "IIIIIIII"
    if e_phoff and e_phnum and e_phentsize >= struct.calcsize(ph_fmt):
        for i in range(min(e_phnum, 4096)):
            vals = r.unpack(ph_fmt, e_phoff + i * e_phentsize)
            if bits == 64:
                p_type, p_flags, p_offset, p_va, _pa, p_filesz = vals[:6]
            else:
                p_type, p_offset, p_va, _pa, p_filesz, _ms, p_flags = vals[:7]
            if p_type == 1:  # PT_LOAD
                info.segments.append((p_va, p_offset, p_filesz))
            if p_type == PT_INTERP:
                r.check(p_offset, min(p_filesz, 4096))
                info.interpreter = r.cstr(p_offset, min(p_filesz, 4096))
            elif p_type == PT_GNU_STACK:
                info.exec_stack = bool(p_flags & 1)

    # --- Secciones
    sh_fmt = "IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII"
    if e_shoff and e_shnum and e_shentsize >= struct.calcsize(sh_fmt):
        raw = []
        for i in range(min(e_shnum, 65535)):
            v = r.unpack(sh_fmt, e_shoff + i * e_shentsize)
            name, stype, flags, addr, offset, size, link, _info, _al, entsize = v
            raw.append(Section("", stype, flags, addr, offset, size, link, entsize))
        if 0 <= e_shstrndx < len(raw):
            names = raw[e_shstrndx]
            for i, s in enumerate(raw):
                name_off = r.unpack("I", e_shoff + i * e_shentsize)[0]
                s.name = r.cstr(names.offset + name_off, 256) if names.offset + name_off < r.size else ""
        info.sections = raw
        for s in raw:
            if s.type != 8 and s.size and s.offset + s.size <= r.size and (s.executable or s.name.startswith("UPX")):
                s.entropy = entropy(data[s.offset:s.offset + min(s.size, ENTROPY_SAMPLE)])
        _symbols(r, info)
        _needed(r, info)

    info.entropy = entropy(data)
    info.upx = any(s.name.startswith("UPX") for s in info.sections) or b"UPX!" in bytes(data[:4096])
    info.go = any(s.name in (".gopclntab", ".go.buildinfo", ".note.go.buildid") for s in info.sections)
    return info


def _symbols(r: _Reader, info: ElfInfo) -> None:
    sym_fmt, sym_size = ("IBBHQQ", 24) if r.bits == 64 else ("IIIBBH", 16)
    imports: set[str] = set()
    funcs: dict[int, Symbol] = {}
    count = 0
    for s in info.sections:
        if s.type not in (SHT_SYMTAB, SHT_DYNSYM) or not s.size:
            continue
        if s.type == SHT_SYMTAB:
            info.has_symtab = True
        if not 0 <= s.link < len(info.sections):
            continue
        strtab = info.sections[s.link]
        r.check(s.offset, s.size)
        entsize = s.entsize if s.entsize >= sym_size else sym_size
        for i in range(s.size // entsize):
            count += 1
            if count > MAX_SYMBOLS:
                return
            v = r.unpack(sym_fmt, s.offset + i * entsize)
            if r.bits == 64:
                st_name, st_info, _o, st_shndx, st_value, st_size = v
            else:
                st_name, st_value, st_size, st_info, _o, st_shndx = v
            if not st_name:
                continue
            name = r.cstr(strtab.offset + st_name, 1024) if st_name < strtab.size else ""
            sym = Symbol(name, st_value, st_size, st_info & 0xF, st_shndx)
            if sym.is_import:
                imports.add(name.split("@", 1)[0])
            elif sym.is_function and st_value not in funcs:
                funcs[st_value] = sym
    info.imports = sorted(imports)
    info.functions = sorted(funcs.values(), key=lambda s: s.value)


def _needed(r: _Reader, info: ElfInfo) -> None:
    for s in info.sections:
        if s.type != SHT_DYNAMIC or not s.size or not 0 <= s.link < len(info.sections):
            continue
        strtab = info.sections[s.link]
        fmt, size = ("qQ", 16) if r.bits == 64 else ("iI", 8)
        r.check(s.offset, s.size)
        for i in range(min(s.size // size, 10000)):
            tag, val = r.unpack(fmt, s.offset + i * size)
            if tag == 0:
                break
            if tag == DT_NEEDED and val < strtab.size:
                info.needed.append(r.cstr(strtab.offset + val, 256))


# --- «¿Qué puede hacer?» ---------------------------------------------------------------

@dataclass(frozen=True)
class Capability:
    severity: Severity
    title: str
    explain: str
    evidence: tuple[str, ...]


# (gravedad, título, explicación, patrón sobre los nombres de función)
# Los patrones casan con las funciones de libc importadas y con los nombres de función
# de Go (net.Dial, os/exec.Command…), que van en la tabla de símbolos de sus binarios.
_RULES: list[tuple[Severity, str, str, str]] = [
    (Severity.HIGH, "Carga módulos en el kernel",
     "Puede meter código en el corazón del sistema. Es lo que hacen los rootkits; un programa "
     "normal casi nunca lo necesita.",
     r"^(init_module|finit_module|delete_module)$|syscall\.InitModule"),
    (Severity.HIGH, "Ejecuta código directamente desde la memoria",
     "Crea ficheros que solo existen en memoria y los ejecuta: técnica para no dejar rastro "
     "en el disco.",
     r"^(memfd_create|fexecve)$|unix\.MemfdCreate"),
    (Severity.MEDIUM, "Puede depurar o manipular otros procesos",
     "Usa ptrace: lo usan los depuradores, pero también el malware para inyectarse en otros "
     "programas o para impedir que lo analicen.",
     r"^ptrace$|syscall\.Ptrace|process_vm_writev"),
    (Severity.MEDIUM, "Acepta conexiones de otros equipos",
     "Abre un puerto y espera a que alguien se conecte. Normal en un servidor; en algo que "
     "no lo es, puede ser una puerta trasera.",
     r"^(listen|accept4?)$|net\.Listen|net\.\(\*TCPListener\)\.Accept"),
    (Severity.MEDIUM, "Cambia sus privilegios",
     "Cambia de usuario o de permisos mientras se ejecuta (setuid, capacidades).",
     r"^(setuid|setgid|setreuid|setresuid|setregid|setresgid|capset|setfsuid)$|syscall\.Setuid"),
    (Severity.LOW, "Se conecta a la red",
     "Abre conexiones con otros equipos o con internet.",
     r"^(socket|connect|getaddrinfo|gethostbyname|sendto|recvfrom|curl_easy_perform)$|"
     r"net\.Dial|net/http\.\(\*Client\)\.Do|net/http\.Get"),
    (Severity.LOW, "Ejecuta otros programas",
     "Puede lanzar órdenes o programas del sistema.",
     r"^(execve|execv|execvp|execvpe|execl|execlp|execle|system|popen|posix_spawnp?)$|"
     r"os/exec\.\(\*Cmd\)\.(Run|Start)|syscall\.Exec"),
    (Severity.LOW, "Se queda corriendo en segundo plano",
     "Se separa de la terminal para seguir funcionando como un servicio.",
     r"^(daemon|setsid)$"),
    (Severity.LOW, "Cambia el nombre con el que aparece",
     "Puede cambiar su nombre en la lista de procesos (prctl), algo que el malware usa para "
     "disfrazarse.",
     r"^prctl$"),
    (Severity.LOW, "Carga código a mano",
     "Abre librerías mientras se ejecuta (dlopen). Normal en programas con plugins.",
     r"^(dlopen|dlmopen)$"),
    (Severity.LOW, "Puede leer el teclado o la pantalla",
     "Usa funciones para capturar teclas o imágenes de la pantalla.",
     r"^(XQueryKeymap|XGrabKeyboard|XRecordEnableContext|XGetImage|XShmGetImage)$"),
    (Severity.LOW, "Cambia los permisos de su propia memoria",
     "Hace ejecutable un trozo de memoria: lo hacen los compiladores al vuelo… y el malware "
     "que se descomprime a sí mismo.",
     r"^mprotect$"),
    (Severity.INFO, "Usa cifrado",
     "Cifra o descifra datos (HTTPS, contraseñas…). Normal; solo preocupa junto a "
     "«recorre carpetas y renombra ficheros» (ransomware).",
     r"^(EVP_EncryptInit_ex|EVP_CipherInit_ex|AES_set_encrypt_key|SSL_connect|gcry_cipher_open)$|"
     r"crypto/aes\.NewCipher"),
    (Severity.INFO, "Recorre carpetas y borra o renombra ficheros",
     "Lista el contenido de carpetas y modifica ficheros.",
     r"^(opendir|readdir|nftw|fts_open)$"),
]
_COMPILED = [(sev, t, e, re.compile(p)) for sev, t, e, p in _RULES]


def capabilities(info: ElfInfo) -> list[Capability]:
    names = list(info.imports)
    if info.go:  # en Go no hay imports de libc: se mira la tabla de símbolos
        names += [f.name for f in info.functions]
    out = []
    for sev, title, explain, rx in _COMPILED:
        hits = sorted({n for n in names if rx.search(n)})
        if hits:
            out.append(Capability(sev, title, explain, tuple(hits[:12])))
    return sorted(out, key=lambda c: -c.severity)


def traits(info: ElfInfo) -> list[Flag]:
    """Rasgos del fichero en sí (no de lo que hace)."""
    flags: list[Flag] = []
    if info.upx:
        flags.append(Flag(Severity.MEDIUM,
                          "Está comprimido con UPX: el código real no se ve hasta que se ejecuta. "
                          "Algunos programas legítimos lo usan, pero es muy habitual en malware."))
    elif info.entropy > 7.4:
        flags.append(Flag(Severity.MEDIUM,
                          f"Su contenido parece cifrado o comprimido (entropía {info.entropy:.2f} de 8): "
                          "puede esconder el código real."))
    if any(s.executable and s.entropy > 7.2 for s in info.sections):
        flags.append(Flag(Severity.MEDIUM, "Tiene código ejecutable con aspecto cifrado."))
    if info.exec_stack:
        flags.append(Flag(Severity.LOW, "Pide una pila ejecutable (técnica antigua, hoy rara)."))
    if not info.sections:
        flags.append(Flag(Severity.MEDIUM,
                          "No tiene tabla de secciones: se la han quitado, algo raro salvo en "
                          "malware o en binarios manipulados."))
    if info.static and not info.go:
        flags.append(Flag(Severity.LOW,
                          "Está enlazado de forma estática (lleva todo dentro). Habitual en "
                          "herramientas portables… y en malware para Linux."))
    if not info.has_symtab and not info.go:
        flags.append(Flag(Severity.INFO,
                          "Sin símbolos de depuración (stripped): normal en programas de las "
                          "distribuciones; hace más difícil leer su código."))
    if info.go:
        flags.append(Flag(Severity.INFO, "Programa escrito en Go."))
    return flags
