"""Fallos de seguridad conocidos en los paquetes instalados, en cualquier distro.

Cada distro publica la información a su manera, así que hay un lector por familia y
todos devuelven lo mismo (`Report`):

| Distro (y derivadas)        | Fuente                                         | Detalle            |
|-----------------------------|------------------------------------------------|--------------------|
| Arch, Manjaro, EndeavourOS… | security.archlinux.org (lo que usa arch-audit) | CVE por paquete    |
| Debian                      | security-tracker.debian.org (lo de debsecan)   | CVE por paquete    |
| Ubuntu, Mint, Pop…          | apt: actualizaciones del canal «-security»     | paquete y versión  |
| Fedora, RHEL, Alma, Rocky   | dnf: avisos de seguridad (advisory/updateinfo) | aviso y gravedad   |
| openSUSE, SLE               | zypper: parches de categoría «security»        | parche, gravedad, CVE |
| Void                        | no publica avisos: solo actualizaciones        | ninguno            |

Privacidad: las listas se DESCARGAN enteras y se comparan aquí. No se envía a nadie qué
paquetes tienes. Se guardan en ~/.cache/atalaya para no descargarlas en cada análisis.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from .paths import cache_dir
from .versions import alpm_compare, dpkg_compare

USER_AGENT = "Atalaya (+linux security audit)"
ARCH_URL = "https://security.archlinux.org/issues/all.json"
DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
ARCH_MAX_AGE = 6 * 3600
DEBIAN_MAX_AGE = 24 * 3600

# Gravedad normalizada: 0 baja · 1 media · 2 alta · 3 crítica.
LEVEL_TEXT = {0: "baja", 1: "media", 2: "alta", 3: "crítica"}

# Tipos de fallo de Arch, en lenguaje llano.
KIND_ES = {
    "arbitrary code execution": "ejecutar código",
    "arbitrary command execution": "ejecutar órdenes",
    "denial of service": "bloquear o tumbar el programa",
    "information disclosure": "filtrar información",
    "privilege escalation": "conseguir más permisos",
    "access restriction bypass": "saltarse restricciones de acceso",
    "authentication bypass": "saltarse la autenticación",
    "certificate verification bypass": "saltarse la verificación de certificados",
    "sandbox escape": "escapar del aislamiento (sandbox)",
    "directory traversal": "leer o escribir fuera de su carpeta",
    "arbitrary filesystem access": "acceder a ficheros que no debería",
    "arbitrary file overwrite": "sobrescribir ficheros",
    "arbitrary file upload": "subir ficheros",
    "cross-site scripting": "inyectar código en una web (XSS)",
    "cross-site request forgery": "falsificar peticiones web (CSRF)",
    "man-in-the-middle": "espiar o alterar una conexión",
    "private key recovery": "recuperar claves privadas",
    "signature forgery": "falsificar firmas",
    "content spoofing": "suplantar contenido",
    "insufficient validation": "aceptar datos que debería rechazar",
    "incorrect calculation": "cálculos incorrectos",
    "open redirect": "redirigir a otra web",
    "url request injection": "inyectar peticiones",
    "sql injection": "inyección SQL",
    "xml external entity injection": "leer ficheros con XML manipulado",
    "silent downgrade": "bajar de versión sin avisar",
    "session hijacking": "robar la sesión",
    "proxy injection": "inyectar un proxy",
    "multiple issues": "varios fallos",
}


@dataclass
class Vuln:
    package: str
    installed: str = ""
    fixed: str | None = None   # versión que lo arregla; None = sin arreglo publicado
    level: int = 1
    kind: str = ""             # qué permite hacer, en español (si la fuente lo dice)
    ids: list[str] = field(default_factory=list)   # CVE
    advisory: str = ""         # AVG-…, FEDORA-…, openSUSE-…
    title: str = ""            # resumen del aviso (zypper)
    minor: bool = False        # la distro lo considera menor (Debian: sin DSA)


@dataclass
class Report:
    distro: str = ""
    source: str = ""           # de dónde sale la información
    detail: str = "cve"        # cve · advisory · updates · none
    vulns: list[Vuln] = field(default_factory=list)
    updates: int | None = None  # actualizaciones pendientes (Void)
    notes: list[str] = field(default_factory=list)
    error: str = ""
    upgrade_cmd: str = ""

    @property
    def fixable(self) -> list[Vuln]:
        return [v for v in self.vulns if v.fixed]

    @property
    def unfixed(self) -> list[Vuln]:
        return [v for v in self.vulns if not v.fixed]


# --- utilidades -----------------------------------------------------------------------

def os_release(path: str = "/etc/os-release") -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        text = Path(path).read_text(errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def family(osr: dict[str, str]) -> str:
    """arch · debian · ubuntu · apt · fedora · suse · void · '' (desconocida)."""
    ids = [osr.get("ID", "").lower(), *osr.get("ID_LIKE", "").lower().split()]
    if ids[0] == "debian":
        return "debian"
    if "ubuntu" in ids:
        return "ubuntu"
    for fam, keys in (("arch", ("arch", "archlinux")), ("void", ("void",)),
                      ("fedora", ("fedora", "rhel", "centos")),
                      ("suse", ("suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles")),
                      ("apt", ("debian",))):
        if any(i in keys for i in ids):
            return fam
    return ""


def _run(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str] | None:
    if not shutil.which(cmd[0]):
        return None
    env = dict(os.environ, LC_ALL="C")
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return None


def _fetch(url: str, dest: Path, max_age: int, timeout: int = 120) -> Path:
    """Descarga `url` a `dest` si no existe o tiene más de `max_age` segundos.

    Si la descarga falla y hay una copia vieja, se usa la vieja (se avisa fuera).
    """
    try:
        if time.time() - dest.stat().st_mtime < max_age:
            return dest
    except OSError:
        pass
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept-Encoding": "gzip"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip":
                data = gzip.decompress(data)
    except OSError:
        if dest.exists():
            return dest
        raise
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


def _age_days(path: Path) -> float | None:
    try:
        return (time.time() - path.stat().st_mtime) / 86400
    except OSError:
        return None


def cve_year(ids: list[str]) -> int | None:
    years = [int(m.group(1)) for i in ids if (m := re.match(r"CVE-(\d{4})-", i))]
    return min(years) if years else None


# --- Arch -------------------------------------------------------------------------------

ARCH_LEVEL = {"Critical": 3, "High": 2, "Medium": 1, "Low": 0}


def arch_match(avgs: list[dict], installed: dict[str, str]) -> list[Vuln]:
    """Lo mismo que arch-audit: afectado si tu versión es anterior a la arreglada, o si
    no hay arreglo y el registro lo da por vulnerable."""
    out = []
    for avg in avgs:
        status = avg.get("status", "")
        if status == "Not affected":
            continue
        fixed = avg.get("fixed")
        for pkg in avg.get("packages", []):
            ver = installed.get(pkg)
            if ver is None:
                continue
            if fixed:
                if alpm_compare(ver, fixed) >= 0:
                    continue
            elif status not in ("Vulnerable", "Unknown"):
                continue
            kinds = [KIND_ES.get(k.strip(), k.strip()) for k in avg.get("type", "").split(",")]
            out.append(Vuln(pkg, ver, fixed, ARCH_LEVEL.get(avg.get("severity", ""), 1),
                            ", ".join(k for k in kinds if k and k != "unknown"),
                            list(avg.get("issues", [])), avg.get("name", "")))
    return out


def _arch(rep: Report) -> None:
    rep.source = "Registro de seguridad de Arch (security.archlinux.org), el mismo de arch-audit"
    rep.upgrade_cmd = "sudo pacman -Syu"
    r = _run(["pacman", "-Q"], timeout=60)
    if r is None or r.returncode != 0:
        rep.error = "No se pudo leer la lista de paquetes (pacman -Q)."
        return
    installed = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
    path = _fetch(ARCH_URL, cache_dir() / "arch-security.json", ARCH_MAX_AGE)
    rep.vulns = arch_match(json.loads(path.read_text()), installed)
    if any(not v.fixed for v in rep.vulns):
        rep.notes.append("El registro de Arch se actualiza poco: muchos fallos «sin arreglo» "
                         "están ya corregidos en versiones nuevas, pero nadie lo ha anotado.")


# --- Detalle de un CVE -------------------------------------------------------------------

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVE_MAX_AGE = 7 * 86400
VECTOR_ES = {"Local": "local: el atacante tiene que estar ya dentro del equipo",
             "Remote": "remoto: se puede atacar por la red",
             "NETWORK": "remoto: se puede atacar por la red",
             "ADJACENT_NETWORK": "desde la misma red local",
             "LOCAL": "local: el atacante tiene que estar ya dentro del equipo",
             "PHYSICAL": "hace falta acceso físico al equipo"}


@dataclass
class CveInfo:
    name: str
    description: str = ""
    kind: str = ""          # qué permite, en español
    vector: str = ""        # local / remoto, en español
    references: list[str] = field(default_factory=list)
    source: str = ""


def cve_sort_key(ref: str) -> tuple[int, int, str]:
    """Orden por año y número (CVE-2025-49796 es más nuevo que CVE-2025-6170)."""
    m = re.match(r"CVE-(\d{4})-(\d+)$", ref)
    return (int(m.group(1)), int(m.group(2)), "") if m else (0, 0, ref)


def cve_urls(cve: str) -> dict[str, str]:
    return {"Arch": f"https://security.archlinux.org/{cve}",
            "NVD": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "CVE.org": f"https://www.cve.org/CVERecord?id={cve}"}


def parse_arch_cve(data: dict) -> CveInfo:
    kinds = [KIND_ES.get(k.strip(), k.strip()) for k in (data.get("type") or "").split(",")]
    return CveInfo(data.get("name", ""), (data.get("description") or "").replace("\r", "").strip(),
                   ", ".join(k for k in kinds if k and k != "unknown"),
                   VECTOR_ES.get(data.get("vector") or "", data.get("vector") or ""),
                   [r for r in data.get("references") or [] if r.startswith("https://")],
                   "Registro de seguridad de Arch")


def parse_nvd_cve(data: dict) -> CveInfo:
    items = data.get("vulnerabilities") or []
    if not items:
        return CveInfo("", source="NVD")
    cve = items[0].get("cve", {})
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    vector = ""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            vector = m.get("cvssData", {}).get("attackVector", "")
            break
        if vector:
            break
    refs = [r.get("url", "") for r in cve.get("references", []) if r.get("url", "").startswith("https://")]
    return CveInfo(cve.get("id", ""), desc.strip(), "", VECTOR_ES.get(vector, vector.lower()),
                   refs[:8], "NVD (base de datos de vulnerabilidades de EE. UU.)")


def cve_details(cve: str, arch: bool) -> CveInfo:
    """Descripción de un CVE. Solo se envía el identificador (CVE-AAAA-NNNN), nunca qué
    paquetes tienes. Se guarda una semana en la caché."""
    if not CVE_RE.match(cve):
        raise ValueError(f"No es un identificador CVE: {cve}")
    if arch:
        try:
            path = _fetch(f"https://security.archlinux.org/{cve}.json",
                          cache_dir() / "cve" / f"arch-{cve}.json", CVE_MAX_AGE, timeout=20)
            info = parse_arch_cve(json.loads(path.read_text()))
            if info.description:
                return info
        except (OSError, ValueError):
            pass
    path = _fetch(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}",
                  cache_dir() / "cve" / f"nvd-{cve}.json", CVE_MAX_AGE, timeout=30)
    return parse_nvd_cve(json.loads(path.read_text()))


# --- Debian -----------------------------------------------------------------------------

DEBIAN_LEVEL = {"high": 2, "medium": 1, "low": 0}


def debian_distill(data: dict, codename: str) -> dict[str, list[list]]:
    """Del JSON enorme del tracker, solo lo de esta versión de Debian (cabe en poco)."""
    out: dict[str, list[list]] = {}
    for src, cves in data.items():
        rows = []
        for cve, info in cves.items():
            rel = info.get("releases", {}).get(codename)
            if not rel:
                continue
            status, fixed = rel.get("status", ""), rel.get("fixed_version")
            urgency = rel.get("urgency", "")
            if status == "resolved" and fixed in (None, "0"):
                continue  # nunca estuvo afectado
            if status == "undetermined" or urgency == "unimportant":
                continue
            rows.append([cve, status, fixed, urgency, bool(rel.get("nodsa"))])
        if rows:
            out[src] = rows
    return out


def debian_match(distilled: dict[str, list[list]],
                 sources: dict[str, tuple[str, list[str]]]) -> tuple[list[Vuln], list[str]]:
    """sources: paquete fuente → (versión, binarios instalados).

    Devuelve los fallos y los paquetes sin soporte de seguridad (end-of-life)."""
    vulns, eol = [], []
    for src, (ver, bins) in sources.items():
        name = src if src in bins or not bins else f"{src} ({', '.join(sorted(bins)[:3])})"
        by_fix: dict[str | None, Vuln] = {}
        for cve, status, fixed, urgency, nodsa in distilled.get(src, []):
            if urgency == "end-of-life":
                eol.append(src)
                continue
            if status == "resolved":
                if dpkg_compare(ver, fixed) >= 0:
                    continue
                key = fixed
            else:
                key = None
            v = by_fix.setdefault(key, Vuln(name, ver, key, 0, minor=True))
            v.ids.append(cve)
            v.level = max(v.level, DEBIAN_LEVEL.get(urgency, 1))
            v.minor = v.minor and (nodsa or urgency == "low")
        vulns.extend(by_fix.values())
    return vulns, sorted(set(eol))


def _debian(rep: Report, codename: str) -> None:
    rep.source = "Debian Security Tracker (security-tracker.debian.org), el mismo de debsecan"
    rep.upgrade_cmd = "sudo apt update && sudo apt upgrade"
    r = _run(["dpkg-query", "-W", "-f",
              "${db:Status-Abbrev}\t${Package}\t${source:Package}\t${source:Version}\n"])
    if r is None or r.returncode != 0:
        rep.error = "No se pudo leer la lista de paquetes (dpkg-query)."
        return
    sources: dict[str, tuple[str, list[str]]] = {}
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[0].startswith("ii"):
            continue
        _, pkg, src, ver = parts
        sources.setdefault(src, (ver, []))[1].append(pkg)
    small = cache_dir() / f"debian-{codename}.json"
    if (_age_days(small) or 99) * 86400 > DEBIAN_MAX_AGE:
        big = _fetch(DEBIAN_URL, cache_dir() / "debian-tracker.json", DEBIAN_MAX_AGE, timeout=300)
        distilled = debian_distill(json.loads(big.read_text()), codename)
        small.write_text(json.dumps(distilled))
        big.unlink(missing_ok=True)  # 100 MB: solo hacía falta para destilar
    rep.vulns, eol = debian_match(json.loads(small.read_text()), sources)
    if eol:
        rep.notes.append("Debian ya no da parches de seguridad para: " + ", ".join(eol[:8])
                         + (" y más." if len(eol) > 8 else "."))
    if rep.unfixed:
        rep.notes.append("Los fallos sin arreglo de Debian son casi siempre menores: el equipo "
                         "de seguridad decide no sacar parche urgente y los corrige en la "
                         "siguiente versión.")


# --- apt (Ubuntu y derivadas) -----------------------------------------------------------

_APT = re.compile(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]")


def apt_security(text: str) -> list[Vuln]:
    """Paquetes cuya actualización viene del canal de seguridad (…-security)."""
    out = []
    for line in text.splitlines():
        m = _APT.match(line.strip())
        if m and any(s.endswith("-security") for s in m.group(2).split(",")):
            out.append(Vuln(m.group(1), m.group(4), m.group(3), 1))
    return out


def _apt(rep: Report) -> None:
    rep.source = "apt: actualizaciones publicadas en el canal de seguridad de tu distribución"
    rep.detail = "advisory"
    rep.upgrade_cmd = "sudo apt update && sudo apt upgrade"
    r = _run(["apt", "list", "--upgradable"], timeout=120)
    if r is None:
        rep.error = "No se pudo usar apt."
        return
    rep.vulns = apt_security(r.stdout)
    age = _age_days(Path("/var/lib/apt/lists"))
    if age is not None and age > 3:
        rep.notes.append(f"La lista de paquetes tiene {age:.0f} días: puede haber arreglos que "
                         "aún no ves. Actualízala con «sudo apt update».")


# --- dnf (Fedora, RHEL…) ----------------------------------------------------------------

DNF_LEVEL = {"critical": 3, "important": 2, "moderate": 1, "low": 0}


def _nevra_name(nevra: str) -> tuple[str, str]:
    base = nevra.rsplit(".", 1)[0] if re.search(r"\.(x86_64|noarch|i686|aarch64|ppc64le|s390x)$",
                                                nevra) else nevra
    parts = base.rsplit("-", 2)
    return (parts[0], "-".join(parts[1:])) if len(parts) == 3 else (base, "")


def dnf_parse(text: str) -> list[Vuln]:
    """Salida de dnf5 (`advisory list --json`) o de dnf4 (`updateinfo list`)."""
    out = []
    text = text.strip()
    if text.startswith("["):
        for a in json.loads(text):
            if a.get("type", "security") != "security":
                continue
            name, ver = _nevra_name(a.get("nevra", ""))
            out.append(Vuln(name, "", ver, DNF_LEVEL.get(str(a.get("severity", "")).lower(), 1),
                            advisory=a.get("name", "")))
        return out
    for line in text.splitlines():  # dnf4: «FEDORA-2024-x Important/Sec. pkg-1.0-1.fc39.x86_64»
        parts = line.split()
        if len(parts) >= 3 and "/Sec" in parts[1]:
            name, ver = _nevra_name(parts[2])
            out.append(Vuln(name, "", ver, DNF_LEVEL.get(parts[1].split("/")[0].lower(), 1),
                            advisory=parts[0]))
    return out


def _dnf(rep: Report) -> None:
    rep.source = "dnf: avisos de seguridad publicados por tu distribución"
    rep.detail = "advisory"
    rep.upgrade_cmd = "sudo dnf upgrade --refresh"
    r = _run(["dnf", "-q", "advisory", "list", "--security", "--json"], timeout=300)
    if r is None or r.returncode != 0 or not r.stdout.strip().startswith("["):
        r = _run(["dnf", "-q", "updateinfo", "list", "--security"], timeout=300)
    if r is None or r.returncode != 0:
        rep.error = "No se pudo consultar dnf."
        return
    rep.vulns = dnf_parse(r.stdout)
    q = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], timeout=60)
    have = dict(line.split("\t", 1) for line in (q.stdout if q else "").splitlines() if "\t" in line)
    for v in rep.vulns:
        v.installed = have.get(v.package, "")


# --- zypper (openSUSE) ------------------------------------------------------------------

def zypper_parse(xml_text: str) -> tuple[list[Vuln], bool]:
    """Parches de seguridad pendientes; y si zypper avisó de que la lista está caducada."""
    out, expired = [], False
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out, expired
    for msg in root.iter("message"):
        if "expired" in (msg.text or ""):
            expired = True
    for up in root.iter("update"):
        # `--category security` también devuelve «recommended» (zypper de Leap 16): filtrar.
        if up.get("kind") != "patch" or up.get("category") != "security" \
                or up.get("status", "needed") != "needed":
            continue
        summary = (up.findtext("summary") or "").strip()
        pkg = re.sub(r"^Security update for\s+", "", summary, flags=re.I) or up.get("name", "")
        ids = [i.get("id", "") for i in up.iter("issue") if i.get("type") == "cve"]
        out.append(Vuln(pkg, "", "(parche)", DNF_LEVEL.get(up.get("severity", ""), 1), "",
                        [f"CVE-{x}" if not x.startswith("CVE") else x for x in ids],
                        up.get("name", ""), summary))
    return out, expired


def _zypper(rep: Report) -> None:
    rep.source = "zypper: parches de seguridad publicados por openSUSE"
    rep.detail = "advisory"
    rep.upgrade_cmd = "sudo zypper patch"
    r = _run(["zypper", "--non-interactive", "--no-refresh", "--xmlout", "list-patches",
              "--category", "security"], timeout=300)
    if r is None:
        rep.error = "No se pudo usar zypper."
        return
    rep.vulns, expired = zypper_parse(r.stdout)
    if expired:
        rep.notes.append("La información de los repositorios está caducada: actualízala con "
                         "«sudo zypper refresh». Si sigue caducada, tu versión de openSUSE puede "
                         "haber dejado de recibir parches.")


# --- Void -------------------------------------------------------------------------------

def _void(rep: Report) -> None:
    rep.source = "xbps: actualizaciones pendientes"
    rep.detail = "updates"
    rep.upgrade_cmd = "sudo xbps-install -Su"
    rep.notes.append("Void Linux no publica una lista de fallos de seguridad, así que no se "
                     "puede saber cuáles de las actualizaciones arreglan uno. Lo seguro es "
                     "mantener el sistema al día.")
    r = _run(["xbps-install", "-Mun"], timeout=300)
    if r is None or r.returncode not in (0, 6):  # 6 = no hay nada que actualizar
        rep.error = "No se pudo consultar xbps."
        return
    rep.updates = len([x for x in r.stdout.splitlines() if x.strip()])


# --- entrada ----------------------------------------------------------------------------

def check(osr: dict[str, str] | None = None) -> Report:
    osr = os_release() if osr is None else osr
    fam = family(osr)
    rep = Report(distro=osr.get("PRETTY_NAME") or osr.get("NAME") or "desconocida")
    try:
        if fam == "arch":
            _arch(rep)
        elif fam == "debian":
            codename = osr.get("VERSION_CODENAME") or "sid"
            _debian(rep, codename)
        elif fam in ("ubuntu", "apt"):
            _apt(rep)
        elif fam == "fedora":
            _dnf(rep)
        elif fam == "suse":
            _zypper(rep)
        elif fam == "void":
            _void(rep)
        else:
            rep.detail = "none"
            rep.error = ("Atalaya aún no sabe consultar los fallos de seguridad de esta "
                         "distribución.")
    except (OSError, ValueError) as exc:
        rep.error = f"No se pudo descargar o leer la lista de fallos: {exc}"
    return rep
