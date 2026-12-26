"""Fecha de alta y registrador: RDAP donde existe, WHOIS donde no (.mx, .co, .cl, .pe…).

De la respuesta solo se conservan la fecha y el registrador. Los datos de la
persona que registró el dominio se descartan aquí mismo, a propósito.
"""

from __future__ import annotations

import re
import socket
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, datetime

from .dominio import limpio, plataforma, registrable
from .red import bajar_json

_CLAVES_FECHA = ("creation date", "created on", "registered on", "registered", "registration date", "fecha de registro", "created")
_LIMITE = re.compile(r"limit exceeded|too many|quota|rate.?limit|excedid|try again later", re.I)
_NO_ESTA = re.compile(r"no match|not found|no entries found|object_not_found|no data found|no existe|domain status: available", re.I)


@dataclass
class Registro:
    estado: str = "sin_consultar"  # ok · sin_fecha · sin_servidor · no_encontrado · no_aplica · error
    fecha: date | None = None
    registrador: str = ""
    fuente: str = ""


def leer_fecha(texto: str) -> date | None:
    texto = texto.strip()
    if m := re.match(r"(\d{4})[-/.](\d{2})[-/.](\d{2})", texto):
        partes = tuple(map(int, m.groups()))
    elif m := re.match(r"(\d{2})\.(\d{2})\.(\d{4})", texto):
        partes = tuple(map(int, reversed(m.groups())))
    elif m := re.match(r"(\d{1,2})-([A-Za-z]{3})-(\d{4})", texto):
        try:
            return datetime.strptime(m[0], "%d-%b-%Y").date()
        except ValueError:
            return None
    else:
        return None  # 03/04/2026 es ambiguo entre países: mejor sin fecha que con una falsa
    try:
        return date(*partes)
    except ValueError:
        return None


def leer_whois(texto: str) -> Registro:
    if _LIMITE.search(texto) and len(texto) < 1500:
        return Registro("error")
    campos: dict[str, str] = {}
    for linea in texto.splitlines():
        if linea.lstrip().startswith(("%", "#", ">>>")):
            continue
        clave, sep, valor = linea.partition(":")
        if sep and valor.strip():
            campos.setdefault(clave.strip().lower(), valor.strip())
    fecha = next((f for k in _CLAVES_FECHA if k in campos and (f := leer_fecha(campos[k]))), None)
    registrador = next((campos[k] for k in ("registrar", "sponsoring registrar", "registrar name") if k in campos), "")
    if not fecha and not registrador:
        return Registro("no_encontrado" if _NO_ESTA.search(texto) else "error")
    return Registro("ok" if fecha else "sin_fecha", fecha, limpio(registrador, 60), "WHOIS")


def leer_rdap(d: dict) -> Registro:
    fecha = next((leer_fecha(e.get("eventDate", "")) for e in d.get("events", []) if e.get("eventAction") == "registration"), None)
    registrador = ""
    for ent in d.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for campo in (ent.get("vcardArray") or [None, []])[1]:
                if campo and campo[0] == "fn":
                    registrador = campo[3]
    return Registro("ok" if fecha else "sin_fecha", fecha, limpio(registrador, 60), "RDAP")


class Consultor:
    def __init__(self):
        self._rdap: dict[str, str] = {}
        self._whois: dict[str, str] = {}
        self._sin_saber: set[str] = set()  # IANA no contestó: no es lo mismo que no tener consulta pública
        self._turnos: dict[str, tuple[threading.Lock, list[float]]] = {}
        self._fallas: dict[str, int] = {}
        self._cerrojo = threading.Lock()

    def preparar(self, dominios: list[str]) -> None:
        catalogo = True
        try:
            for tlds, urls in bajar_json("https://data.iana.org/rdap/dns.json")["services"]:
                for t in tlds:
                    self._rdap[t] = next((u for u in urls if u.startswith("https")), urls[0])
        except Exception:
            catalogo = False  # todavía queda WHOIS
        for cc in {d.rsplit(".", 1)[-1] for d in dominios} - set(self._rdap):
            texto = self._whois_crudo("whois.iana.org", cc)
            if m := re.search(r"^(?:refer|whois):[ \t]*(\S+)", texto or "", re.M):
                self._whois[cc] = m[1]
            elif not (texto and catalogo):
                self._sin_saber.add(cc)

    @staticmethod
    def _whois_crudo(servidor: str, pregunta: str, espera: float = 8) -> str | None:
        try:
            with socket.create_connection((servidor, 43), espera) as s:
                s.settimeout(espera)
                s.sendall(f"{pregunta}\r\n".encode())
                trozos, total = [], 0
                while total < 200_000 and (b := s.recv(4096)):
                    trozos.append(b)
                    total += len(b)
            return b"".join(trozos).decode("utf-8", "replace")
        except OSError:
            return None

    def _turno(self, servidor: str, pausa: float) -> None:
        """Una consulta a la vez por servidor, con pausa: son servicios públicos."""
        with self._cerrojo:
            cerrojo, ultimo = self._turnos.setdefault(servidor, (threading.Lock(), [0.0]))
        with cerrojo:
            falta = ultimo[0] + pausa - time.monotonic()
            if falta > 0:
                time.sleep(falta)
            ultimo[0] = time.monotonic()

    def uno(self, dominio: str) -> Registro:
        dominio = registrable(dominio)
        cc = dominio.rsplit(".", 1)[-1]
        if plataforma(dominio):
            return Registro("no_aplica")  # la fecha sería la de la plataforma, no la de la página
        servidor = self._rdap.get(cc) or self._whois.get(cc)
        if not servidor:
            return Registro("error" if cc in self._sin_saber else "sin_servidor")
        if self._fallas.get(servidor, 0) >= 4:
            return Registro("error")  # nos está limitando: insistir solo empeora
        if cc in self._rdap:
            self._turno(servidor, 0.15)
            try:
                r = leer_rdap(bajar_json(f"{servidor.rstrip('/')}/domain/{dominio}", 10))
            except urllib.error.HTTPError as e:
                r = Registro("no_encontrado" if e.code == 404 else "error")
            except Exception:
                r = Registro("error")
        else:
            self._turno(servidor, 0.7)
            texto = self._whois_crudo(servidor, dominio)
            r = leer_whois(texto) if texto else Registro("error")
        with self._cerrojo:
            self._fallas[servidor] = self._fallas.get(servidor, 0) + 1 if r.estado == "error" else 0
        return r

    def todos(self, dominios: list[str], avance=None) -> dict[str, Registro]:
        def tarea(d: str) -> tuple[str, Registro]:
            r = self.uno(d)
            if avance:
                avance()
            return d, r

        with ThreadPoolExecutor(12) as ex:
            return dict(ex.map(tarea, dominios))
