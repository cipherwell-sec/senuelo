"""Revisión web opcional (--web). Es lo único que SÍ contacta al sitio sospechoso.

Baja una página, sin ejecutar nada, y solo de direcciones públicas: un dominio
malicioso puede apuntar a 127.0.0.1 o a tu red interna para usarte de puente.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from .dominio import limpio
from .red import AGENTE

_CLAVE = re.compile(rb"<input[^>]+type\s*=\s*[\"']?password", re.I)
_BLOQUEADA = re.compile(r"suspected phishing|takedown notice|deceptive site|reported for phishing|account suspended|site suspended", re.I)
_TITULO = re.compile(rb"<title[^>]*>(.*?)</title", re.I | re.S)


@dataclass
class Pagina:
    estado: str = "sin_respuesta"  # ok · sin_respuesta · bloqueada
    codigo: int = 0
    titulo: str = ""
    destino: str = ""
    pide_clave: bool = False
    menciona_marca: bool = False

    @property
    def retirada(self) -> bool:
        """El proveedor ya la quitó o la marcó."""
        return bool(_BLOQUEADA.search(self.titulo))

    @property
    def no_esta(self) -> bool:
        return self.estado == "ok" and self.codigo in (404, 410)


def ip_publica(host: str, puerto: int) -> str | None:
    """Primera IP del host, solo si TODAS son públicas."""
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        return None
    if not ips or not all(ipaddress.ip_address(i.split("%")[0]).is_global for i in ips):
        return None
    return sorted(ips, key=lambda i: ":" in i)[0]


def _pedir(url: str, espera: float):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    puerto = u.port or (443 if u.scheme == "https" else 80)
    ip = ip_publica(u.hostname, puerto)
    if not ip:
        return None
    # Se conecta a la IP ya revisada, no al nombre: así no puede cambiar entre medio.
    s = socket.create_connection((ip, puerto), espera)
    try:
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # interesa la página, no confiar en ella
            s = ctx.wrap_socket(s, server_hostname=u.hostname)
        c = http.client.HTTPConnection(u.hostname, puerto, timeout=espera)
        c.sock = s
        c.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""), headers={"User-Agent": AGENTE, "Accept": "text/html"})
        r = c.getresponse()
        return r.status, r.getheader("Location"), r.read(512_000)
    finally:
        s.close()


def revisar(dominio: str, marca: str, espera: float = 7) -> Pagina:
    for esquema in ("https", "http"):
        url, r = f"{esquema}://{dominio}/", None
        try:
            for _ in range(5):
                r = _pedir(url, espera)
                if r is None:
                    return Pagina("bloqueada")
                if r[0] in (301, 302, 303, 307, 308) and r[1]:
                    url = urljoin(url, r[1])
                    continue
                break
        except (OSError, http.client.HTTPException, ValueError):
            continue
        codigo, _, cuerpo = r
        t = _TITULO.search(cuerpo)
        return Pagina(
            "ok", codigo, limpio(t[1].decode("utf-8", "replace"), 90) if t else "",
            (urlsplit(url).hostname or "").lower(),
            bool(_CLAVE.search(cuerpo)), marca.encode() in cuerpo.lower(),
        )
    return Pagina()
