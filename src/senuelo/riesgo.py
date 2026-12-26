"""Puntaje de riesgo explicado: cada punto trae su razón.

El puntaje ordena qué revisar primero. No prueba fraude.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from .correo import mx_compartido
from .dominio import a_unicode, datos, plataforma, registrable, separar
from .registro import Registro
from .resolucion import Huella
from .variantes import Variante
from .web import Pagina

NIVELES = (("critico", 70), ("alto", 50), ("medio", 30), ("bajo", 0))
ORDEN_NIVEL = ("critico", "alto", "medio", "bajo", "propio")

_BASE = {"subdominio": 45, "plataforma": 26, "alojado": 16, "imitacion": 30, "visual": 30, "ortografia": 22, "tecleo": 15, "tld": 12, "certificado": 6, "bits": 5}

# La imitación vive dentro del dominio de otro: su edad, su correo y su dueño no dicen nada de ella.
_EN_CASA_AJENA = ("subdominio", "alojado", "plataforma")

# Dominios de los DNS de estacionamiento. Ojo: dns-parking.com es el DNS normal de Hostinger, no va aquí.
_ESTACIONADO = {"sedoparking.com", "bodis.com", "parkingcrew.net", "afternic.com", "dan.com", "above.com", "abovedomains.com", "parklogic.com",
                "undeveloped.com", "hugedomains.com", "namebrightdns.com", "uniregistrymarket.link", "cashparking.com"}
_CORPORATIVOS = ("markmonitor", "csc corporate", "corporation service", "safenames", "com laude", "nom-iq", "brandshelter",
                 "ip mirror", "gandi corporate", "lexsynergy", "ebrand")


@dataclass
class Hallazgo:
    variante: Variante
    dns: Huella
    registro: Registro = field(default_factory=Registro)
    cert_desde: date | None = None
    en_certificados: bool = False
    pagina: Pagina | None = None
    reportado: bool = False  # aparece en una lista pública de phishing
    nuevo: int = 0  # visto en la lista de dominios nuevos: días que tiene, como máximo
    lote: int = 0  # cuántos parecidos se registraron el mismo día con el mismo registrador
    puntaje: int = 0
    nivel: str = "bajo"
    razones: list[tuple[int, str]] = field(default_factory=list)

    @property
    def dominio(self) -> str:
        return self.variante.dominio

    @property
    def legible(self) -> str:
        return a_unicode(self.dominio)

    def dias(self, hoy: date | None = None) -> int | None:
        return ((hoy or date.today()) - self.registro.fecha).days if self.registro.fecha else None


def corporativo(registrador: str) -> bool:
    return any(c in registrador.lower() for c in _CORPORATIVOS)


def motivo_propio(h: Hallazgo, objetivo: str, original: Huella, reg_original: Registro, propios: tuple[str, ...] = ()) -> str:
    """¿Parece un registro defensivo de la propia marca? Devuelve la razón o ''."""
    if registrable(h.dominio) in propios:
        return "está en tu lista de dominios propios"
    propio = lambda host: registrable(host) == objetivo if host.count(".") else False  # noqa: E731
    if h.pagina and h.pagina.destino and registrable(h.pagina.destino) == objetivo:
        return "redirige al sitio oficial"
    if any(map(propio, h.dns.ns)):
        return "usa los servidores DNS de la marca"
    if any(map(propio, h.dns.mx)):
        return "recibe correo en los servidores de la marca"
    compartidos = {m for m in set(h.dns.mx) & set(original.mx) if not mx_compartido(m)}
    if compartidos:
        return "mismo servidor de correo que el original"
    if plataforma(h.dominio):
        return ""  # la IP y los DNS son de la plataforma: no dicen de quién es la página
    en_cloudflare = any(n.endswith("ns.cloudflare.com") for n in h.dns.ns)
    if set(h.dns.a) & set(original.a) and not en_cloudflare:
        return "misma dirección IP que el original"
    if len(h.dns.ns) >= 4 and h.dns.ns == original.ns:
        return "mismos servidores DNS que el original"
    if corporativo(h.registro.registrador) and h.registro.registrador.lower() == reg_original.registrador.lower():
        return "mismo registrador corporativo que el original"
    return ""


def evaluar(h: Hallazgo, objetivo: str, original: Huella, reg_original: Registro, hoy: date | None = None, propios: tuple[str, ...] = ()) -> Hallazgo:
    v, r = h.variante, []
    marca = separar(objetivo)[0]

    if motivo := motivo_propio(h, objetivo, original, reg_original, propios):
        h.puntaje, h.nivel, h.razones = 0, "propio", [(0, f"Parece de la propia marca: {motivo}. Confírmalo con ella")]
        return h

    if h.reportado:
        # La lista guarda reportes de hace años: lo que ya no contesta no es urgente.
        vivo = h.dns.a and not h.dns.comodin or h.pagina
        r.append((45 if vivo else 10, "Ya fue reportado como phishing (Phishing.Database)" + ("" if vivo else ". Falta saber si sigue activo")))

    if v.tecnica == "senuelo":
        r.append((20 + 5 * v.peso, f"Marca + «{v.palabra}» ({nombre_categoria(v.categoria)})"))
    else:
        texto = {
            "subdominio": "Trae el dominio original completo dentro de otro dominio",
            "imitacion": "Imita la dirección completa del original",
            "visual": "A simple vista se confunde con el original",
            "ortografia": "Falta de ortografía que suena igual",
            "tecleo": "Error de tecleo del original",
            "tld": "La marca exacta con otra terminación",
            "certificado": "Contiene la marca",
            "plataforma": f"Página en una plataforma gratuita ({plataforma(v.dominio)}), donde no piden identificarse",
            "alojado": f"Usa la marca como subdominio de {registrable(v.dominio)}" + ("" if h.reportado else ". Puede ser un proveedor"),
            "bits": "Un carácter de diferencia",
        }[v.tecnica]
        r.append((_BASE[v.tecnica], texto))
        if v.palabra:
            r.append((4 * v.peso, f"Con la palabra «{v.palabra}» ({nombre_categoria(v.categoria)})"))

    if v.dominio.rsplit(".", 1)[-1] in datos("tlds.toml")["abusados"]:
        r.append((6, f"Terminación .{v.dominio.rsplit('.', 1)[-1]}, frecuente en abuso"))
    if h.dns.comodin and not h.pagina:
        r.append((0, "Aquí cualquier nombre contesta: solo --web dice si la página sigue publicada"))
    elif h.dns.a:
        r.append((8, "Tiene un servidor activo"))
    if h.dns.mx and v.tecnica not in _EN_CASA_AJENA:
        r.append((14, "Puede recibir correo (MX activo)"))
    if h.dns.rota:
        r.append((0, "Registrado, pero sus servidores DNS fallan"))
    elif h.dns.sin_saber:
        r.append((0, f"No se pudo comprobar: {' y '.join(h.dns.sin_saber)}. Repite el análisis"))
    elif not h.dns.a and not h.dns.mx:
        r.append((0, "Registrado, sin web ni correo por ahora"))

    dias = h.dias(hoy)
    ajeno = v.tecnica in _EN_CASA_AJENA  # la edad es del dominio que lo hospeda, no de la imitación
    if dias is not None and ajeno and dias > 365:
        if v.tecnica == "subdominio":
            r.append((0, f"El dominio que lo hospeda tiene {dias // 365} {'año' if dias < 730 else 'años'}: puede ser un sitio hackeado"))
    elif dias is None and h.nuevo:
        r.append((16 if v.tecnica == "certificado" else 28, f"Registrado hace menos de {h.nuevo} días"))
    elif dias is not None:
        # Si lo demás del nombre no dice nada, ser nuevo pesa menos: puede ser un negocio que empieza.
        if dias <= 30:
            r.append((16 if v.tecnica == "certificado" else 28, f"Registrado hace {max(dias, 0)} días"))
        elif dias <= 90:
            r.append((10 if v.tecnica == "certificado" else 20, f"Registrado hace {dias} días"))
        elif dias <= 365:
            r.append((8, f"Registrado hace {dias // 30} meses"))
        elif dias > 5 * 365:
            r.append((-18, f"Lleva {dias // 365} años registrado"))
        elif dias > 2 * 365:
            r.append((-8, f"Lleva {dias // 365} años registrado"))

    if any(registrable(n) in _ESTACIONADO for n in h.dns.ns if "." in n):
        r.append((-15, "Estacionado o en venta"))
    if h.lote >= 3:
        r.append((10, f"Parte de un lote: {h.lote} parecidos, mismo día y mismo registrador"))
    if corporativo(h.registro.registrador):
        r.append((-25, "Registrador corporativo, raro en fraude"))
    if len(marca) <= 4 and v.tecnica in ("tecleo", "ortografia", "bits", "tld", "visual"):
        r.append((-12, "Marca corta: puede ser otra empresa"))

    if h.pagina and h.pagina.no_esta:
        r.append((-20, "La página ya no está publicada"))
    elif h.pagina and h.pagina.retirada:
        r.append((25, "Su proveedor ya la marcó o la retiró por abuso"))
    elif h.pagina and h.pagina.estado == "ok":
        if h.pagina.pide_clave and h.pagina.menciona_marca:
            r.append((30, "La página nombra a la marca y pide contraseña"))
        elif h.pagina.pide_clave:
            r.append((12, "La página pide contraseña"))
        elif h.pagina.menciona_marca:
            r.append((8, "La página nombra a la marca"))

    h.puntaje = max(0, min(100, sum(p for p, _ in r)))
    h.nivel = next(n for n, piso in NIVELES if h.puntaje >= piso)
    h.razones = r
    return h


def marcar_lotes(hallazgos: list[Hallazgo]) -> None:
    """Varios parecidos dados de alta juntos: una campaña, o la marca protegiéndose. Conviene saberlo."""
    grupos: dict[tuple, list[Hallazgo]] = {}
    for h in hallazgos:
        if h.registro.fecha and h.registro.registrador and h.variante.tecnica not in _EN_CASA_AJENA:
            grupos.setdefault((h.registro.fecha, h.registro.registrador.lower()), []).append(h)
    for g in grupos.values():
        for h in g:
            h.lote = len(g)


def agrupar(hallazgos: list[Hallazgo]) -> list[list[Hallazgo]]:
    """Los de un mismo lote se explican una sola vez."""
    grupos: dict[object, list[Hallazgo]] = {}
    for h in hallazgos:
        clave = (h.registro.fecha, h.registro.registrador, h.variante.tecnica, h.puntaje) if h.lote >= 3 else h.dominio
        grupos.setdefault(clave, []).append(h)
    return list(grupos.values())


def nombre_categoria(cat: str) -> str:
    if cat.startswith("pais."):
        return f"señuelo de {datos('senuelos.toml')['pais'][cat[5:]]['nombre']}"
    return {"paqueteria": "paquetería", "credito": "crédito", "propia": "palabra tuya", "lugar": "nombre del país", "ingles": "palabra en inglés"}.get(cat, cat)
