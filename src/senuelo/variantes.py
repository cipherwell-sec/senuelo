"""Genera los dominios que un atacante registraría para hacerse pasar por la marca.

Las variantes tipográficas clásicas salen de dnstwist. Encima van las que
funcionan en español: palabras señuelo por país, faltas de ortografía que
suenan igual y dominios que imitan la terminación del original.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import dnstwist

from .dominio import DominioInvalido, a_ascii, a_unicode, datos, esqueleto, plataforma, registrable, separar

PERFILES = ("rapido", "normal", "profundo")
NOMBRE_PERFIL = {"rapido": "rápido", "normal": "normal", "profundo": "profundo"}

# De más a menos específica: si dos técnicas llegan al mismo dominio, gana la primera.
TECNICAS = {
    "subdominio": "Trae tu dominio completo dentro de otro",
    "senuelo": "Marca + palabra señuelo",
    "plataforma": "Página en una plataforma gratuita",
    "alojado": "La marca como subdominio de otro sitio",
    "imitacion": "Imita la dirección completa",
    "visual": "Se ve igual (homoglifo)",
    "ortografia": "Suena igual en español",
    "tld": "Misma marca, otra terminación",
    "tecleo": "Error de tecleo",
    "certificado": "Contiene la marca",
    "bits": "Un bit de diferencia",
}
_ORDEN = {t: i for i, t in enumerate(TECNICAS)}

_DNSTWIST = {
    "homoglyph": "visual", "cyrillic": "visual", "bitsquatting": "bits", "various": "imitacion",
    **dict.fromkeys(("addition", "insertion", "omission", "repetition", "replacement",
                     "transposition", "vowel-swap", "plural", "hyphenation"), "tecleo"),
}


@dataclass(frozen=True)
class Variante:
    dominio: str
    tecnica: str
    palabra: str = ""
    categoria: str = ""
    peso: int = 0


def paises_de(dominio: str) -> list[str]:
    cc = separar(dominio)[1].rsplit(".", 1)[-1]
    return [cc] if cc in datos("senuelos.toml")["pais"] else []


def palabras(paises: list[str], perfil: str = "normal", extra: tuple[str, ...] = ()) -> dict[str, tuple[str, int]]:
    """palabra -> (categoría, peso)."""
    dic = datos("senuelos.toml")
    out: dict[str, tuple[str, int]] = {}
    for w in extra:
        out[w] = ("propia", 3)
    for cat, g in dic["comun"].items():
        if perfil != "rapido" or g["peso"] >= 3:
            for w in g["palabras"]:
                out.setdefault(w, (cat, g["peso"]))
    # Sin país definido (un .com sin --pais) valen las palabras de todos.
    todos = list(dic["pais"])
    for cc in (todos if perfil == "profundo" or not paises else paises):
        for w in dic["pais"][cc]["palabras"]:
            out.setdefault(w, (f"pais.{cc}", dic["pais"][cc]["peso"]))
        for w in dic["pais"][cc]["lugar"]:
            out.setdefault(w, ("lugar", 2))
    return out


def ortografia(marca: str) -> set[str]:
    """Una falta de ortografía a la vez, de las que en español suenan igual."""
    out: set[str] = set()

    def cambia(viejo: str, nuevo: str, antes_de: str = "") -> None:
        i = marca.find(viejo)
        while i >= 0:
            sig = marca[i + len(viejo): i + len(viejo) + 1]
            if not antes_de or (sig and sig in antes_de):
                out.add(marca[:i] + nuevo + marca[i + len(viejo):])
            i = marca.find(viejo, i + 1)

    for a, b in (("b", "v"), ("s", "z"), ("ll", "y"), ("i", "y"), ("mb", "nb"), ("mp", "np")):
        cambia(a, b)
        cambia(b, a)
    for a, b in (("c", "s"), ("c", "z"), ("s", "c"), ("z", "c"), ("g", "j"), ("j", "g"), ("qu", "k"), ("k", "qu"), ("qu", "c")):
        cambia(a, b, "ei")
    for a, b in (("c", "k"), ("k", "c")):
        cambia(a, b, "aoulr")
    for doble in ("rr", "ss", "cc", "nn", "tt", "ff", "pp"):
        cambia(doble, doble[0])
    for n in ("n", "ni", "ny", "nn", "gn"):
        cambia("ñ", n)
    if marca[0] == "h":
        out.add(marca[1:])
    elif marca[0] in "aeiou":
        out.add("h" + marca)
    out.discard(marca)
    return {v for v in out if len(v) >= 3}


def _un_cambio(a: str, b: str) -> bool:
    """Un solo carácter sustituido (o un par, como m -> rn)."""
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    j = 0
    while j < min(len(a), len(b)) - i and a[-1 - j] == b[-1 - j]:
        j += 1
    return max(len(a), len(b)) - i - j <= (1 if len(a) == len(b) else 2)


def _de_dnstwist(marca: str, tld: str, perfil: str):
    f = dnstwist.Fuzzer(f"{marca}.{tld}")
    # dnstwist no reconoce todos los segundos niveles de la región (gob.mx, fin.ec…).
    f.subdomain, f.domain, f.tld = "", a_unicode(marca), tld
    f.generate(list(_DNSTWIST))
    for p in f.domains:
        tecnica = _DNSTWIST[p["fuzzer"]]
        if tecnica == "bits" and perfil == "rapido":
            continue
        if p["fuzzer"] == "homoglyph" and perfil != "profundo":
            if not _un_cambio(a_unicode(marca), a_unicode(separar(p["domain"])[0])):
                continue
        yield p["domain"], tecnica


# Palabras cortas que unen, y que no dicen nada por sí solas.
_ENLACES = frozenset("de del en el la los las mi tu su y e a al por para con com www web net my the id es co new nuevo nueva".split())


def _se_lee(texto: str, dic) -> bool:
    """¿El texto se puede partir completo en palabras conocidas y números? ('miportal24' sí, 'kee' no)."""
    bien = [True] + [False] * len(texto)
    for fin in range(1, len(texto) + 1):
        bien[fin] = any(bien[ini] and ((t := texto[ini:fin]) in dic or t in _ENLACES or t.isdigit()) for ini in range(max(0, fin - 18), fin))
    return bien[-1]


def encaja(etiqueta: str, marca: str, dic) -> bool:
    """¿La marca está ahí de verdad, o son letras que coinciden? «nuvia» no está en «manuviapment».

    Vale si toca un borde de la palabra o si lo que la rodea se puede leer.
    Una marca de ocho letras o más casi nunca aparece por casualidad.
    """
    i = etiqueta.find(marca)
    while i >= 0:
        antes = etiqueta[:i].rsplit("-", 1)[-1]
        despues = etiqueta[i + len(marca):].split("-", 1)[0]
        if len(marca) >= 8 or not antes or not despues or _se_lee(antes, dic) or _se_lee(despues, dic):
            return True
        i = etiqueta.find(marca, i + 1)
    return False


def _palabra_en(resto: str, dic: dict[str, tuple[str, int]]) -> str:
    """La palabra señuelo de más peso: suelta entre guiones o pegada, si es de cuatro letras o más."""
    trozos = [t for t in re.split(r"[.\-\d]+", resto) if t]
    halladas = [t for t in trozos if t in dic]
    halladas += [w for w in dic if len(w) >= 4 and any(t.startswith(w) or t.endswith(w) for t in trozos)]
    return max(halladas, key=lambda w: (dic[w][1], len(w)), default="")


def clasificar(host: str, objetivo: str, dic: dict[str, tuple[str, int]], tecnica: str = "", imitacion: str = "") -> Variante | None:
    """Clasifica un nombre encontrado (no generado). None si solo coincide por casualidad.

    `tecnica` e `imitacion` vienen puestas cuando no trae la marca sino algo parecido: «bancosonbra-login.xyz».
    """
    marca, base = separar(objetivo)[0], registrable(host)
    if base == objetivo:
        return None
    etiqueta, arriba = separar(base)[0], host.removesuffix(base).strip(".")
    if f".{objetivo}." in f".{host}.":
        # Se guarda desde donde empieza la imitación: lo de la izquierda cambia en cada víctima.
        return Variante(host[f".{host}.".index(f".{objetivo}."):], "subdominio")
    if tecnica:
        w = _palabra_en(host.removesuffix("." + separar(base)[1]).replace(imitacion, "-", 1), dic)
        return Variante(base, tecnica, w, *(dic[w] if w else ("", 0)))
    if etiqueta.startswith("xn--"):
        leido = esqueleto(etiqueta)
        if encaja(leido, marca, dic):
            w = _palabra_en(leido.replace(marca, "-", 1), dic)
            return Variante(base, "visual", w, *(dic[w] if w else ("", 0)))
    if encaja(etiqueta, marca, dic):
        w = _palabra_en(etiqueta.replace(marca, "-", 1), dic)
        if plataforma(base):
            return Variante(base, "plataforma", w, *(dic[w] if w else ("", 0)))
        return Variante(base, "senuelo", w, *dic[w]) if w else Variante(base, "certificado")
    partes = arriba.split(".") if arriba else []
    for i in range(len(partes) - 1, -1, -1):
        if encaja(partes[i], marca, dic):
            corto = ".".join([*partes[i:], base])
            w = _palabra_en(corto.replace(marca, "-", 1).removesuffix("." + separar(base)[1]), dic)
            return Variante(corto, "alojado", w, *(dic[w] if w else ("", 0)))
    return None


def parecidas(objetivo: str) -> dict[str, str]:
    """Cómo se ve la marca mal escrita: {'bancosonbra': 'ortografia', …}. Para reconocerla en nombres ajenos."""
    marca, tld = separar(objetivo)
    if len(marca) < 6:
        return {}  # con marcas cortas, un cambio de letra ya es otra palabra
    out = {separar(d)[0]: t for d, t in _de_dnstwist(marca, tld, "rapido") if t in ("visual", "tecleo")}
    out |= dict.fromkeys(ortografia(a_unicode(marca)), "ortografia")
    return {k: t for k, t in out.items() if marca not in k and "-" not in k and len(k) >= 6}


def nombres_en_plataforma(marca: str) -> list[tuple[str, str]]:
    """[(etiqueta, palabra)]: «banco-empresa», «empresa-login»…"""
    ws = [w for w in datos("plataformas.toml")["palabras"] if w != marca]
    return [(marca, ""), *((f"{marca}-{w}", w) for w in ws), *((f"{w}-{marca}", w) for w in ws)]


def generar(objetivo: str, paises: list[str], perfil: str = "normal", extra: tuple[str, ...] = ()) -> dict[str, Variante]:
    marca, tld = separar(objetivo)
    dic_pais, tlds = datos("senuelos.toml")["pais"], datos("tlds.toml")
    out: dict[str, Variante] = {}

    def agrega(dominio: str, tecnica: str, palabra: str = "", categoria: str = "", peso: int = 0) -> None:
        try:
            dominio = a_ascii(dominio)
        except DominioInvalido:
            return
        previa = out.get(dominio)
        if dominio != objetivo and (previa is None or _ORDEN[tecnica] < _ORDEN[previa.tecnica]):
            out[dominio] = Variante(dominio, tecnica, palabra, categoria, peso)

    del_pais = [t for cc in paises for t in dic_pais[cc]["tlds"]]
    cercanos = list(dict.fromkeys([tld, *tlds["principales"], *(del_pais if perfil != "rapido" else [])]))
    lejanos = ["net", "info", "online", "site", "shop", "xyz", "top"] if perfil == "profundo" else []

    # 1 · marca + palabra señuelo
    base = a_unicode(marca)
    for w, (cat, peso) in palabras(paises, perfil, extra).items():
        if w == base:
            continue
        formas = (f"{base}-{w}", f"{base}{w}") if perfil == "rapido" else (f"{base}-{w}", f"{base}{w}", f"{w}-{base}", f"{w}{base}")
        for etiqueta in formas:
            for t in cercanos + lejanos:
                agrega(f"{etiqueta}.{t}", "senuelo", w, cat, peso)

    # 2 · imitación de la dirección completa: empresacommx.com, www-empresa.com…
    pegado, guion = tld.replace(".", ""), tld.replace(".", "-")
    for etiqueta in {f"{base}{pegado}", f"{base}-{guion}", f"{base}com", f"{base}-com", f"www{base}", f"www-{base}"}:
        for t in cercanos + (lejanos or ["online", "site"]):
            agrega(f"{etiqueta}.{t}", "imitacion")

    # 3 · faltas de ortografía
    for v in ortografia(base):
        for t in cercanos:
            agrega(f"{v}.{t}", "ortografia")

    # 4 · otra terminación
    otros = [*tlds["genericos"], *tlds["abusados"], *(t for p in dic_pais.values() for t in p["tlds"])]
    if perfil == "rapido":
        otros = [*tlds["genericos"][:6], *tlds["abusados"][:10], *del_pais]
    for t in otros:
        agrega(f"{base}.{t}", "tld")

    # 5 · plataformas gratuitas donde el DNS dice si el nombre está en uso
    pl = datos("plataformas.toml")
    if perfil != "rapido":
        dic = palabras(paises, "profundo", extra)
        for suf in pl["por_dns"]:
            for etiqueta, w in nombres_en_plataforma(base):
                agrega(f"{etiqueta}.{suf}", "plataforma", w, *(dic.get(w, ("", 0))))

    # 6 · tecleo, homoglifos y bits (dnstwist)
    for t in dict.fromkeys([tld, "com"] if perfil != "rapido" else [tld]):
        for dominio, tecnica in _de_dnstwist(marca, t, perfil):
            agrega(dominio, tecnica)
    return out
