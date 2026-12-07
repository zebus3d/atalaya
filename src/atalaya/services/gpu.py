"""Memoria de vídeo (VRAM) que usa cada proceso.

Dos fuentes:
- AMD e Intel (y cualquier driver DRM moderno): /proc/PID/fdinfo/N de los descriptores
  abiertos sobre /dev/dri/*, con las claves drm-resident-vram o drm-memory-vram.
- NVIDIA (driver propietario, que no las rellena): `nvidia-smi -q -d PIDS`.

En un portátil híbrido la NVIDIA duerme cuando nadie la usa, y llamar a nvidia-smi la
despierta y gasta batería. Por eso solo se le pregunta si ya está despierta.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

_PCI = Path("/sys/bus/pci/devices")
_KIB = 1024


def _nvidia_devices() -> list[Path]:
    out = []
    try:
        for dev in _PCI.iterdir():
            if (dev / "vendor").read_text().strip() == "0x10de" and \
                    (dev / "class").read_text().startswith("0x03"):
                out.append(dev)
    except OSError:
        pass
    return out


def _nvidia_awake() -> bool:
    for dev in _nvidia_devices():
        try:
            if (dev / "power" / "runtime_status").read_text().strip() != "suspended":
                return True
        except OSError:
            return True  # sin gestión de energía: siempre despierta
    return False


def parse_nvidia_pids(text: str) -> dict[int, int]:
    """PID → bytes, a partir de la salida de `nvidia-smi -q -d PIDS`."""
    out: dict[int, int] = {}
    pid = None
    for line in text.splitlines():
        key, _, value = (s.strip() for s in line.partition(":"))
        if key == "Process ID":
            pid = int(value) if value.isdigit() else None
        elif key == "Used GPU Memory" and pid is not None:
            m = re.match(r"(\d+)\s*MiB", value)
            if m:
                out[pid] = out.get(pid, 0) + int(m.group(1)) * _KIB * _KIB
            pid = None
    return out


def _nvidia() -> dict[int, int]:
    if not shutil.which("nvidia-smi") or not _nvidia_awake():
        return {}
    try:
        r = subprocess.run(["nvidia-smi", "-q", "-d", "PIDS"], capture_output=True, text=True,
                           timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_nvidia_pids(r.stdout) if r.returncode == 0 else {}


def parse_fdinfo(text: str) -> tuple[str, int] | None:
    """(identificador del cliente DRM, bytes de VRAM) de un fdinfo, o None si no informa."""
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    raw = fields.get("drm-resident-vram") or fields.get("drm-memory-vram")
    if raw is None or "drm-client-id" not in fields:
        return None
    m = re.match(r"(\d+)\s*(KiB|MiB|GiB)?", raw)
    if not m:
        return None
    mult = {"KiB": _KIB, "MiB": _KIB ** 2, "GiB": _KIB ** 3}.get(m.group(2) or "", 1)
    return f"{fields.get('drm-pdev', '')}/{fields['drm-client-id']}", int(m.group(1)) * mult


def _drm() -> dict[int, int]:
    out: dict[int, int] = {}
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        seen: set[str] = set()  # varios descriptores pueden ser el mismo cliente
        try:
            fds = os.scandir(f"/proc/{pid}/fd")
        except OSError:
            continue
        with fds:
            for fd in fds:
                try:
                    if not os.readlink(fd.path).startswith("/dev/dri/"):
                        continue
                    with open(f"/proc/{pid}/fdinfo/{fd.name}") as f:
                        parsed = parse_fdinfo(f.read())
                except OSError:
                    continue
                if parsed and parsed[0] not in seen:
                    seen.add(parsed[0])
                    out[pid] = out.get(pid, 0) + parsed[1]
    return out


def vram_by_pid() -> dict[int, int]:
    """PID → bytes de VRAM, sumando todas las tarjetas. Solo los procesos que usan alguna."""
    out = _drm()
    for pid, size in _nvidia().items():
        out[pid] = out.get(pid, 0) + size
    return {pid: size for pid, size in out.items() if size > 0}
