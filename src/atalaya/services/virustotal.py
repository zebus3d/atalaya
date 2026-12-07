"""Consultar VirusTotal (API v3) por hash y, si el usuario lo confirma, subir el fichero.

- Consultar por hash NO envía el fichero: solo su SHA-256. Es lo que se hace siempre.
- Subir el fichero lo hace público para los clientes de pago de VirusTotal. La UI lo
  avisa y pide confirmación antes de llamar a `upload()`. Nunca se sube nada solo.
- La clave se guarda en ~/.config/atalaya/virustotal.key con permisos 0600 y se manda
  en la cabecera `x-apikey`, nunca en la URL ni en el log.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .paths import config_dir

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui/file/"
SMALL_UPLOAD = 32 * 1024 * 1024       # hasta aquí, POST /files directo
MAX_UPLOAD = 650 * 1024 * 1024        # límite de VirusTotal con upload_url
TIMEOUT = 30
USER_AGENT = "Atalaya/0.1 (+linux security audit)"


class VTError(Exception):
    """Fallo hablando con VirusTotal, con un mensaje apto para el usuario."""


@dataclass
class Report:
    sha256: str
    found: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    names: list[str] = field(default_factory=list)
    detections: list[tuple[str, str]] = field(default_factory=list)  # (motor, resultado)
    label: str = ""
    last_analysis: int = 0

    @property
    def total(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    @property
    def url(self) -> str:
        return GUI + self.sha256


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


# --- Clave ----------------------------------------------------------------------------

def key_path() -> Path:
    return config_dir() / "virustotal.key"


def load_key() -> str:
    env = os.environ.get("VT_API_KEY", "").strip()
    if env:
        return env
    try:
        return key_path().read_text().strip()
    except OSError:
        return ""


def save_key(key: str) -> None:
    key = key.strip()
    path = key_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not key:
        path.unlink(missing_ok=True)
        return
    # Se crea ya con 0600: nunca existe ni un instante con permisos abiertos.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key)
    os.chmod(path, 0o600)


# --- HTTP -------------------------------------------------------------------------------

def _ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _request(url: str, key: str, data: bytes | None = None,
             content_type: str | None = None, timeout: int = TIMEOUT) -> dict:
    if not key:
        raise VTError("Falta la clave de la API de VirusTotal (Ajustes).")
    if not url.startswith("https://"):
        raise VTError("URL de VirusTotal no segura.")
    headers = {"x-apikey": key, "accept": "application/json", "User-Agent": USER_AGENT}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise
        msg = {
            401: "La clave de VirusTotal no es válida.",
            403: "VirusTotal ha denegado la petición (¿clave sin permisos?).",
            429: "Has superado el límite de la API gratuita (4 consultas/minuto, "
                 "500/día). Espera un poco.",
        }.get(exc.code, f"VirusTotal respondió con un error HTTP {exc.code}.")
        raise VTError(msg) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VTError(f"No se pudo conectar con VirusTotal: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise VTError("VirusTotal devolvió una respuesta que no se entiende.") from exc


def parse_report(sha: str, payload: dict) -> Report:
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {}) or {}
    detections = sorted(
        (engine, (r or {}).get("result") or "")
        for engine, r in results.items()
        if (r or {}).get("category") in ("malicious", "suspicious")
    )
    label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
    return Report(
        sha256=sha,
        found=True,
        malicious=int(stats.get("malicious", 0)),
        suspicious=int(stats.get("suspicious", 0)),
        harmless=int(stats.get("harmless", 0)),
        undetected=int(stats.get("undetected", 0)),
        names=list(attrs.get("names", []))[:10],
        detections=detections,
        label=label,
        last_analysis=int(attrs.get("last_analysis_date", 0) or 0),
    )


def lookup(sha256: str, key: str | None = None) -> Report:
    """Busca un hash. `found=False` si VirusTotal nunca lo ha visto."""
    sha256 = sha256.strip().lower()
    if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        raise VTError("Eso no es un SHA-256 válido.")
    try:
        payload = _request(f"{API}/files/{sha256}", key if key is not None else load_key())
    except urllib.error.HTTPError:
        return Report(sha256=sha256, found=False)
    return parse_report(sha256, payload)


def _multipart(path: Path) -> tuple[bytes, str]:
    boundary = "----atalaya" + secrets.token_hex(16)
    # El nombre va entre comillas: se quitan comillas y saltos de línea del nombre real.
    safe_name = path.name.replace('"', "_").replace("\r", "_").replace("\n", "_")
    head = (f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + path.read_bytes() + tail, f"multipart/form-data; boundary={boundary}"


def upload(path: str | Path, key: str | None = None) -> str:
    """Sube el fichero. Devuelve el id del análisis. Solo tras confirmación del usuario."""
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_UPLOAD:
        raise VTError("El fichero pasa de 650 MB, el máximo que acepta VirusTotal.")
    key = key if key is not None else load_key()
    url = f"{API}/files"
    if size > SMALL_UPLOAD:
        url = _request(f"{API}/files/upload_url", key).get("data", "")
        if not str(url).startswith("https://"):
            raise VTError("VirusTotal no devolvió una URL de subida válida.")
    body, ctype = _multipart(p)
    payload = _request(url, key, data=body, content_type=ctype, timeout=600)
    return payload.get("data", {}).get("id", "")


def analysis_status(analysis_id: str, key: str | None = None) -> str:
    """'queued', 'in-progress' o 'completed'."""
    payload = _request(f"{API}/analyses/{analysis_id}", key if key is not None else load_key())
    return payload.get("data", {}).get("attributes", {}).get("status", "")
