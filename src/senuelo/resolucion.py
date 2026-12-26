"""Consulta DNS masiva. Solo pregunta a servidores DNS: nunca toca al dominio sospechoso.

Por defecto usa DNS cifrado (DoT) hacia resolutores que no filtran. Hay dos razones:

· Muchos routers y proveedores interceptan el puerto 53 y descartan paquetes
  cuando ven cientos de consultas; por DoT van todas en una sola conexión.
· Los DNS «con protección» (Quad9, los familiares, los de varias empresas)
  contestan que un dominio de phishing no existe. Aquí eso ocultaría hallazgos.
"""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import ssl
import struct
from dataclasses import dataclass, field
from itertools import count

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver

from .dominio import plataforma, registrable

ABIERTOS = ("1.1.1.1", "8.8.8.8")


class DNSCaido(RuntimeError):
    pass


@dataclass
class Huella:
    existe: bool | None = None  # None = no se pudo saber
    ns: list[str] = field(default_factory=list)
    a: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    rota: bool = False      # delegado, pero sus servidores DNS fallan
    comodin: bool = False   # su dominio contesta a cualquier nombre: el DNS no confirma que siga activo
    sin_saber: tuple[str, ...] = ()  # qué quedó sin comprobar: «web», «correo»


@dataclass
class Respuesta:
    estado: str  # ok · vacio · nx · rota · error
    valores: list[str] = field(default_factory=list)
    zona_propia: bool = False


def _leer(m: dns.message.Message, nombre: str, tipo: str) -> Respuesta:
    rc = m.rcode()
    if rc == dns.rcode.NXDOMAIN:
        return Respuesta("nx")
    if rc == dns.rcode.SERVFAIL:
        return Respuesta("rota")
    if rc != dns.rcode.NOERROR:
        return Respuesta("error")
    rd = dns.rdatatype.from_text(tipo)
    if tipo == "TXT":  # un texto largo llega partido en trozos; el orden y las mayúsculas importan
        textos = [b"".join(x.strings).decode("utf-8", "replace") for rr in m.answer if rr.rdtype == rd for x in rr]
        return Respuesta("ok" if textos else "vacio", textos)
    campo = {"NS": "target", "MX": "exchange"}.get(tipo)
    vals = [(getattr(x, campo).to_text(True).lower() if campo else x.address) for rr in m.answer if rr.rdtype == rd for x in rr]
    if tipo == "A":  # 0.0.0.0 y las direcciones internas no llevan a nadie: así apagan una página los DNS dinámicos
        vals = [v for v in vals if ipaddress.ip_address(v).is_global]
    zona = any(rr.rdtype == dns.rdatatype.SOA and rr.name.to_text(True).lower() == nombre for rr in (*m.answer, *m.authority))
    vals = sorted({v for v in vals if v and v != "."})  # «.» es MX nulo: no recibe correo
    return Respuesta("ok" if vals else "vacio", vals, zona)


# ------------------------------------------------------------------ DNS cifrado
class _Conexion:
    """Una conexión TLS con muchas consultas en vuelo, emparejadas por su id."""

    def __init__(self, ip: str):
        self.ip = ip
        self.w: asyncio.StreamWriter | None = None
        self.pendientes: dict[int, asyncio.Future] = {}
        self.cerrojo, self.cupo, self.ids = asyncio.Lock(), asyncio.Semaphore(60), count(secrets.randbelow(60000))
        self.tarea: asyncio.Task | None = None
        self.suelta = False

    async def abrir(self) -> None:
        async with self.cerrojo:
            if self.w and not self.w.is_closing():
                return
            r, self.w = await asyncio.wait_for(
                asyncio.open_connection(self.ip, 853, ssl=ssl.create_default_context(), server_hostname=self.ip), 5)
            self.tarea = asyncio.create_task(self._escuchar(r, self.w))

    async def _escuchar(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                largo = struct.unpack("!H", await r.readexactly(2))[0]
                m = dns.message.from_wire(await r.readexactly(largo), ignore_trailing=True)
                f = self.pendientes.pop(m.id, None)
                if f and not f.done():
                    f.set_result(m)
        except (OSError, EOFError, dns.exception.DNSException):
            pass
        finally:
            w.close()
            viejas, self.pendientes = self.pendientes, {}
            for f in viejas.values():
                if not f.done():
                    f.set_exception(ConnectionError("conexión cerrada"))

    def soltar(self) -> None:
        """Deja de usarse: lo que esperaba respuesta falla ya, y se pregunta en otro lado."""
        self.suelta = True
        if self.w:
            self.w.close()
        for f in self.pendientes.values():
            if not f.done():
                f.set_exception(ConnectionError("servidor saturado"))

    async def pedir(self, nombre: str, tipo: str, espera: float) -> dns.message.Message:
        async with self.cupo:
            if self.suelta:
                raise ConnectionError("servidor saturado")
            await self.abrir()
            q = dns.message.make_query(nombre + ".", tipo)
            q.id = next(self.ids) % 65536
            f = self.pendientes[q.id] = asyncio.get_running_loop().create_future()
            cable = q.to_wire()
            self.w.write(struct.pack("!H", len(cable)) + cable)
            try:
                m = await asyncio.wait_for(f, espera)
            finally:
                self.pendientes.pop(q.id, None)
            if not m.question or m.question[0].name != q.question[0].name:
                raise ConnectionError("respuesta de otra consulta")
            return m

    async def cerrar(self) -> None:
        if self.w:
            self.w.close()
        if self.tarea:
            self.tarea.cancel()
            await asyncio.gather(self.tarea, return_exceptions=True)


class Cifrado:
    PACIENCIA = 4  # consultas perdidas seguidas antes de dejar de usar un servidor

    def __init__(self, ips):
        self.conexiones = [_Conexion(ip) for ip in ips]
        self.turno = count()
        self.perdidas: dict[str, int] = {}
        self.cansados: list[_Conexion] = []

    @property
    def nombre(self) -> str:
        return "DNS cifrado (" + ", ".join(c.ip for c in self.conexiones) + ")"

    async def preparar(self) -> bool:
        res = await asyncio.gather(*(c.abrir() for c in self.conexiones), return_exceptions=True)
        self.conexiones = [c for c, r in zip(self.conexiones, res) if not isinstance(r, BaseException)]
        return bool(self.conexiones) and (await self.consulta("com", "NS")).estado == "ok"

    def _anotar(self, c: _Conexion, contesto: bool) -> None:
        """Los servidores públicos frenan a quien pregunta mucho: si uno se atora, siguen los demás."""
        self.perdidas[c.ip] = 0 if contesto else self.perdidas.get(c.ip, 0) + 1
        if self.perdidas[c.ip] >= self.PACIENCIA and len(self.conexiones) > 1 and c in self.conexiones:
            self.conexiones.remove(c)
            self.cansados.append(c)
            c.soltar()

    async def consulta(self, nombre: str, tipo: str) -> Respuesta:
        i, ultima = next(self.turno), Respuesta("error")
        for intento in range(4):
            c = self.conexiones[(i + intento) % len(self.conexiones)]
            try:
                r = _leer(await c.pedir(nombre, tipo, 3 if intento < 2 else 5), nombre, tipo)
            except (OSError, asyncio.TimeoutError, dns.exception.DNSException):
                self._anotar(c, False)
                await asyncio.sleep(0.2 * intento)
                continue
            self._anotar(c, True)
            if r.estado not in ("rota", "error"):
                return r
            if ultima.estado == "rota" == r.estado:
                return r  # dos respuestas coinciden: está rota de verdad
            ultima = r
        return ultima

    async def cerrar(self) -> None:
        await asyncio.gather(*(c.cerrar() for c in (*self.conexiones, *self.cansados)))


# ------------------------------------------------------------------ DNS común
class Ritmo:
    """Cuántas consultas van a la vez: sube de a poco y baja en cuanto la red pierde paquetes."""

    PISO, TECHO = 8, 200

    def __init__(self, inicial: float = 16):
        self.limite = inicial
        self.en_curso = 0
        self._ultima_baja = 0.0
        self._cond = asyncio.Condition()

    async def __aenter__(self):
        async with self._cond:
            await self._cond.wait_for(lambda: self.en_curso < self.limite)
            self.en_curso += 1

    async def __aexit__(self, *_):
        async with self._cond:
            self.en_curso -= 1
            self._cond.notify(2)

    def anotar(self, hubo_perdida: bool, ahora: float) -> None:
        if not hubo_perdida:
            self.limite = min(self.TECHO, self.limite + 1 / self.limite)
        elif ahora - self._ultima_baja > 1:
            self.limite, self._ultima_baja = max(self.PISO, self.limite * 0.75), ahora


class Comun:
    INTENTO = 1.0

    def __init__(self, ips=None):
        self.r = dns.asyncresolver.Resolver(configure=not ips)
        if ips:
            self.r.nameservers = list(ips)
        self.r.timeout, self.r.lifetime = self.INTENTO, 5
        self.ritmo = Ritmo()
        self.nombre = "DNS común (" + (", ".join(ips) if ips else "el del sistema") + ")"

    async def preparar(self) -> bool:
        return any([(await self.consulta("com", "NS")).estado == "ok" for _ in range(2)])

    async def consulta(self, nombre: str, tipo: str) -> Respuesta:
        reloj = asyncio.get_running_loop().time
        async with self.ritmo:
            inicio = reloj()
            try:
                r = await self.r.resolve(nombre + ".", tipo, raise_on_no_answer=False, search=False)
                return _leer(r.response, nombre, tipo)
            except dns.resolver.NXDOMAIN:
                return Respuesta("nx")
            except dns.resolver.NoNameservers:
                return Respuesta("rota")
            except (dns.exception.DNSException, OSError):
                return Respuesta("error")
            finally:
                self.ritmo.anotar(reloj() - inicio >= self.INTENTO, reloj())

    async def cerrar(self) -> None: ...


# ------------------------------------------------------------------ recorrido
async def elegir(servidores: list[str] | None):
    """DNS cifrado si se puede; si no, el común. `servidores` puede ser ['sistema']."""
    if servidores == ["sistema"]:
        opciones = [Comun()]
    elif servidores:
        opciones = [Cifrado(servidores), Comun(servidores)]
    else:
        opciones = [Cifrado(ABIERTOS), Comun()]
    for t in opciones:
        if await t.preparar():
            return t
        await t.cerrar()
    raise DNSCaido("Ningún servidor DNS responde. Revisa tu conexión o prueba con --dns sistema")


async def huella(t, nombre: str) -> Huella:
    ns = await t.consulta(nombre, "NS")
    if ns.estado == "nx":
        return Huella(False)
    a, mx = await asyncio.gather(t.consulta(nombre, "A"), t.consulta(nombre, "MX"))
    if "nx" in (a.estado, mx.estado):
        return Huella(False)
    estados = {ns.estado, a.estado, mx.estado}
    if not (ns.valores or a.valores or mx.valores or ns.zona_propia):
        if "rota" in estados:
            return Huella(True, rota=True)  # la terminación lo delega, pero nadie contesta por él
        return Huella(None if "error" in estados else False)
    # Una consulta perdida no es un «no tiene»: se anota para repetirla o avisar.
    falta = tuple(n for n, r in (("web", a), ("correo", mx)) if r.estado == "error")
    return Huella(True, ns.valores, a.valores, mx.valores, sin_saber=falta)


def _redes(ips) -> set[str]:
    """Los primeros tres números de cada IP: las plataformas grandes rotan el último."""
    return {ip.rsplit(".", 1)[0] for ip in ips}


async def _comodin(t, tld: str) -> tuple[str, set[str]]:
    """Algunas terminaciones contestan a cualquier nombre: hay que saberlo antes de creerles."""
    return tld, _redes((await t.consulta(f"{secrets.token_hex(9)}.{tld}", "A")).valores)


async def recorrer(t, nombres: list[str], avance=None, vistos: bool = False) -> dict[str, Huella]:
    """`vistos`: otra fuente ya comprobó que esos nombres se usaron, no son una suposición."""
    padres = {d.split(".", 1)[1] for d in nombres}
    comodines = dict(await asyncio.gather(*(_comodin(t, p) for p in padres)))
    out: dict[str, Huella] = {}

    async def uno(d: str, avisar: bool) -> None:
        h = await huella(t, d)
        falsas = comodines.get(d.split(".", 1)[1])
        if falsas and h.existe and not h.ns and _redes(h.a) <= falsas:
            # Contesta igual que un nombre inventado. Si solo lo adivinamos, no cuenta. Si otra
            # fuente lo vio, sí: el phishing suele poner un comodín para crear subdominios.
            # Pero si contesta el país entero, como .ph, un dominio sin NS es que no existe.
            propio = registrable(d) == d and not plataforma(d)
            h = Huella(True, h.ns, h.a, h.mx, comodin=True) if vistos and not propio else Huella(False)
        out[d] = h
        if avisar and avance:
            avance()

    await asyncio.gather(*(uno(d, True) for d in nombres))
    dudosos = [d for d, h in out.items() if h.existe is None or h.sin_saber]
    for d in dudosos:  # de uno en uno y sin prisa
        await uno(d, False)
        if len(dudosos) > 40:
            break  # la red está mal: se avisa en Fuentes en vez de esperar minutos
    return out


async def _todas(nombres, servidores, avance, vistos):
    t = await elegir(servidores)
    try:
        return await recorrer(t, nombres, avance, vistos), t.nombre
    finally:
        await t.cerrar()


def resolver(nombres: list[str], servidores: list[str] | None = None, avance=None, vistos: bool = False) -> tuple[dict[str, Huella], str]:
    """Devuelve las huellas y el nombre del servicio DNS que se usó."""
    return asyncio.run(_todas(nombres, servidores, avance, vistos))


def leer_servidores(texto: str | None) -> list[str] | None:
    if not texto:
        return None
    if texto.strip().lower() == "sistema":
        return ["sistema"]
    return [str(ipaddress.ip_address(x.strip())) for x in texto.split(",") if x.strip()]
