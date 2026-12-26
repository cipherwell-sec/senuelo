"""Listas públicas que se bajan completas y se buscan aquí, en tu computadora.

Así ningún servidor se entera de qué marca estás revisando. Son dos:

· Dominios nuevos (hagezi/nrd, GPL-3.0): unos 14 millones, de los últimos 28 días. Es
  donde está el fraude de hoy, con nombres que nadie adivina. Trae casi todo lo que
  termina en .com, .xyz, .top y similares, pero solo una parte de lo que termina en país
  (.mx, .pe, .cl…): esos registros no publican sus altas.
· Phishing reportado (Phishing.Database, MIT): lo que otros ya denunciaron.

Se guardan un tiempo para no pedirlas en cada análisis, y no se redistribuyen.
OpenPhish y urlscan.io tienen datos parecidos, pero no permiten el uso comercial sin
permiso. Por eso no se usan.
"""

from __future__ import annotations

import os
import re
import tempfile
import time
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .dominio import DominioInvalido, a_ascii, esqueleto
from .red import AGENTE

NOMBRE = "Phishing.Database"
_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
_URL_NUEVOS = "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/{}.txt"
SEMANAS = {7: "nrd7", 14: "nrd14-8", 21: "nrd21-15", 28: "nrd28-22"}  # hasta cuántos días tienen -> archivo
_TOPE = 150_000_000


class ListaMala(ValueError):
    pass


@dataclass
class Lista:
    estado: str = "omitida"  # ok · parcial · caida · omitida
    detalle: str = ""
    dominios: frozenset[str] = field(default_factory=frozenset)


@dataclass
class Nuevos:
    estado: str = "omitida"
    detalle: str = ""
    dominios: dict[str, int] = field(default_factory=dict)  # dominio -> días que tiene, como máximo
    revisados: int = 0


# ------------------------------------------------------------------ bajar y guardar
def carpeta() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "senuelo"


def descomprimir(b: bytes, tope: int = _TOPE) -> bytes:
    """Con tope: un archivo pequeño puede inflarse hasta llenar la memoria."""
    if b[:2] != b"\x1f\x8b":
        return b
    d = zlib.decompressobj(31)
    out = d.decompress(b, tope)
    if d.unconsumed_tail:
        raise ListaMala("es demasiado grande")
    if not d.eof:
        raise ListaMala("llegó incompleta")
    return out


def _bajar(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=30) as r:
        b = r.read(_TOPE + 1)
    if len(b) > _TOPE:
        raise ListaMala("es demasiado grande")
    return b


def guardar(ruta: Path, b: bytes) -> None:
    """Primero aparte y luego se renombra: si se corta a la mitad, no queda una lista incompleta."""
    try:
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ruta.parent, delete=False) as f:
            f.write(b)
        os.replace(f.name, ruta)
    except OSError:
        pass  # sin copia local también funciona


def _abrir(b: bytes, minimo: int) -> bytes:
    texto = descomprimir(b)
    if texto.count(b"\n") < minimo:
        raise ListaMala("llegó incompleta")
    return texto


def traer(nombre: str, url: str, horas: float, minimo: int) -> tuple[bytes | None, str]:
    """(contenido, aviso). Si no se puede bajar, usa la copia guardada y lo dice."""
    ruta, aviso = carpeta() / f"{nombre}.gz", ""
    try:
        edad = time.time() - ruta.stat().st_mtime
    except OSError:
        edad = -1
    if not 0 <= edad < horas * 3600:
        try:
            b = _bajar(url)
            texto = _abrir(b, minimo)
            guardar(ruta, b)
            return texto, ""
        except Exception as e:
            aviso = str(e) if isinstance(e, ListaMala) else f"no se pudo bajar ({type(e).__name__})"
    try:
        texto = _abrir(ruta.read_bytes(), minimo)
    except (OSError, ListaMala, zlib.error):
        return None, aviso or f"la copia guardada está dañada: borra {ruta}"
    return texto, aviso and f"{aviso}; se usó la copia del {datetime.fromtimestamp(ruta.stat().st_mtime):%d/%m/%Y}"


# ------------------------------------------------------------------ phishing reportado
def leer(texto: bytes) -> frozenset[str]:
    return frozenset(x for x in texto.decode("utf-8", "replace").lower().split() if "." in x)


def cargar() -> Lista:
    texto, aviso = traer("phishing", _URL, 12, 1000)
    if texto is None:
        return Lista("caida", aviso)
    return Lista("parcial" if aviso else "ok", aviso, leer(texto))


def buscar(lista: Lista, marca: str, parecidas: dict[str, str]) -> dict[str, str]:
    """Nombres de la lista que traen la marca ('') o una de sus imitaciones (cuál).

    `parecidas` va de etiqueta a técnica: {'bancosonbra': 'ortografia', …}.
    """
    out: dict[str, str] = {}
    for h in lista.dominios:
        if marca in h:
            imitacion = ""
        else:
            imitacion = next((t for t in re.split(r"[.-]", h) if t in parecidas), None)
            if imitacion is None:
                continue
        try:
            out[a_ascii(h)] = imitacion
        except DominioInvalido:
            continue
    return out


# ------------------------------------------------------------------ dominios nuevos
def lineas_con(texto: bytes, aguja: bytes):
    """Las líneas que contienen la aguja. Mucho más rápido que recorrer millones una por una."""
    i = texto.find(aguja)
    while i >= 0:
        ini, fin = texto.rfind(b"\n", 0, i) + 1, texto.find(b"\n", i)
        fin = len(texto) if fin < 0 else fin
        yield texto[ini:fin].decode("ascii", "replace").strip().lower()
        i = texto.find(aguja, fin)


def _con_marca(texto: bytes, marca: str) -> set[str]:
    halladas = {x for x in lineas_con(texto, marca.encode()) if not x.startswith("#")}
    # Letras disfrazadas: «xn--…» se lee «bancosombra» con una letra de otro alfabeto.
    halladas |= {x for x in lineas_con(texto, b"xn--") if marca in esqueleto(x)}
    out = set()
    for x in halladas:
        try:
            out.add(a_ascii(x))
        except DominioInvalido:
            continue
    return out


def nuevos(marca: str, dias: int = 28) -> Nuevos:
    if len(marca) < 4:
        return Nuevos("omitida", f"«{marca}» es muy corta: saldrían miles de dominios ajenos")

    def una(x: tuple[int, str]):
        edad, archivo = x
        texto, aviso = traer(archivo, _URL_NUEVOS.format(archivo), 20, 100_000)
        return edad, aviso, set() if texto is None else _con_marca(texto, marca), 0 if texto is None else texto.count(b"\n")

    n, avisos, faltan = Nuevos("ok"), [], 0
    pedidas = [(d, a) for d, a in SEMANAS.items() if d <= dias]
    with ThreadPoolExecutor(2) as ex:  # de dos en dos: abiertas ocupan unos 60 MB cada una
        for edad, aviso, doms, total in ex.map(una, pedidas):
            n.revisados += total
            faltan += not total
            if aviso:
                avisos.append(aviso)
            for d in doms:
                n.dominios[d] = min(edad, n.dominios.get(d, edad))
    if avisos:
        n.estado = "caida" if faltan == len(pedidas) else "parcial"
        n.detalle = (f"faltan {faltan} de {len(pedidas)} semanas: " if faltan else "") + avisos[0]
    return n
