"""Transparencia de certificados (crt.sh): nombres con la marca que nadie pudo adivinar."""

from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.parse
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from . import crtsh
from .dominio import DominioInvalido, a_ascii, intermediario, plataforma, registrable, separar
from .listas import carpeta, descomprimir, guardar
from .red import bajar_json
from .registro import leer_fecha


@dataclass
class Certificados:
    estado: str = "omitido"  # ok · copia · caido · omitido
    detalle: str = ""
    vistos: dict[str, date | None] = field(default_factory=dict)  # nombre -> primer certificado


def leer(filas: list[dict], objetivo: str) -> Certificados:
    marca = separar(objetivo)[0]
    c = Certificados("ok")
    for f in filas:
        desde = leer_fecha(str(f.get("not_before", "")))
        for nombre in {*str(f.get("name_value", "")).split("\n"), str(f.get("common_name", ""))}:
            try:
                host = a_ascii(nombre.removeprefix("*."))
            except DominioInvalido:
                continue
            if marca not in host or registrable(host) == objetivo or intermediario(host):
                continue
            if f.get("vencido") and (plataforma(host) or marca not in separar(host)[0]):
                continue  # una página que ya se fue de un sitio ajeno: casi todo es soporte y proveedores viejos
            c.vistos[host] = min(filter(None, (c.vistos.get(host), desde)), default=None)
    return c


def buscar(objetivo: str) -> Certificados:
    """crt.sh falla seguido, así que la última respuesta buena se guarda y sirve de respaldo."""
    marca = separar(objetivo)[0]
    if len(marca) < 4:
        return Certificados("omitido", f"«{marca}» es muy corta: saldrían miles de dominios ajenos")
    ruta = carpeta() / "certificados" / f"{marca}.json.gz"
    copia, edad = _copia(ruta)
    if copia and edad < 6 * 3600:
        return leer(copia, objetivo)
    filas, detalle = _preguntar(marca)
    if filas:
        guardar(ruta, gzip.compress(json.dumps(filas).encode()))
        return leer(filas, objetivo)
    if copia and edad < 30 * 86400:
        c = leer(copia, objetivo)
        c.estado, c.detalle = "copia", f"{detalle}; se usó la copia del {datetime.fromtimestamp(time.time() - edad):%d/%m/%Y}"
        return c
    return Certificados("caido", detalle)


def _copia(ruta: Path) -> tuple[list[dict], float]:
    try:
        edad = time.time() - ruta.stat().st_mtime
        filas = json.loads(descomprimir(ruta.read_bytes()))
        return (filas, edad) if edad >= 0 and isinstance(filas, list) else ([], 0)
    except (OSError, ValueError, zlib.error):
        return [], 0


def _preguntar(marca: str) -> tuple[list[dict], str]:
    """(filas, por qué no hay). Primero la base de datos; si rechaza la conexión, la página web."""
    inicio = time.monotonic()
    try:
        if filas := crtsh.nombres(marca):
            return filas, ""
        detalle = "crt.sh respondió vacío"
    except Exception as e:
        detalle = f"crt.sh no respondió ({type(e).__name__})"
    if time.monotonic() - inicio > 10:
        return [], detalle  # la web usa la misma base saturada: insistir es esperar por nada
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%{marca}%", "output": "json", "exclude": "expired", "deduplicate": "Y"})
    for i in range(2):
        time.sleep(4 * i)
        try:
            if filas := bajar_json(url, 20):
                return filas, ""
            # Saturado, crt.sh a veces contesta 200 con una lista vacía. Eso no es «sin hallazgos».
            detalle = "crt.sh respondió vacío, señal de que está saturado"
        except urllib.error.HTTPError as e:
            detalle = f"crt.sh respondió {e.code}"
        except Exception as e:
            detalle = f"crt.sh no respondió ({type(e).__name__})"
    return [], detalle
