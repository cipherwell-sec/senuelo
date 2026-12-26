"""Lectura y separación de dominios. Nada de esto toca la red."""

from __future__ import annotations

import re
import tomllib
import unicodedata
from functools import lru_cache
from importlib.resources import files

import idna

_FQDN = re.compile(r"(?=^.{4,253}$)^((?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?!-)[a-z0-9-]{2,63}(?<!-)$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+")


class DominioInvalido(ValueError):
    pass


@lru_cache
def datos(nombre: str) -> dict:
    return tomllib.loads((files("senuelo") / "datos" / nombre).read_text("utf-8"))


def limpio(texto: object, largo: int = 120) -> str:
    """Texto ajeno (WHOIS, títulos web) sin secuencias de control ni saltos de dirección."""
    return " ".join(_CONTROL.sub(" ", str(texto)).split())[:largo]


def a_ascii(dominio: str) -> str:
    dominio = dominio.strip().strip(".").lower()
    if not dominio.isascii():
        try:
            dominio = idna.encode(dominio, uts46=True).decode()
        except idna.IDNAError as e:
            raise DominioInvalido(f"«{limpio(dominio)}» no es un dominio válido") from e
    if not _FQDN.match(dominio):
        raise DominioInvalido(f"«{limpio(dominio)}» no es un dominio válido")
    return dominio


def a_unicode(dominio: str) -> str:
    if "xn--" not in dominio:
        return dominio
    partes = []
    for p in dominio.split("."):
        try:
            partes.append(idna.decode(p) if p.startswith("xn--") else p)
        except idna.IDNAError:
            partes.append(p)
    return ".".join(partes)


# Letras de otros alfabetos que se dibujan casi igual que las nuestras.
_GEMELAS = str.maketrans({
    # cirílico
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "м": "m", "т": "t", "в": "b", "к": "k", "н": "h", "г": "r", "п": "n",
    # griego
    "α": "a", "ο": "o", "ε": "e", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u", "ρ": "p", "η": "n", "ω": "w",
    # armenio y latinas raras
    "ո": "n", "ս": "u", "ց": "g", "օ": "o", "ɡ": "g", "ɑ": "a", "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŧ": "t", "ƅ": "b", "ʏ": "y",
})


def esqueleto(dominio: str) -> str:
    """Cómo se lee a simple vista: sin acentos y con las letras disfrazadas en su forma común."""
    texto = unicodedata.normalize("NFKD", a_unicode(dominio)).translate(_GEMELAS)
    return "".join(c for c in texto if not unicodedata.combining(c))


@lru_cache
def _sufijos(clave: str) -> frozenset[str]:
    return frozenset(datos("plataformas.toml")[clave])


def _partir(dominio: str) -> tuple[str, str, bool]:
    p = dominio.split(".")
    for n in (3, 2):
        if len(p) > n and (suf := ".".join(p[-n:])) in _sufijos("sufijos"):
            return p[-n - 1], suf, True
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in datos("tlds.toml")["segundo_nivel"]:
        return p[-3], ".".join(p[-2:]), False
    return p[-2], p[-1], False


def separar(dominio: str) -> tuple[str, str]:
    """'www.empresa.com.mx' -> ('empresa', 'com.mx'); 'empresa.vercel.app' -> ('empresa', 'vercel.app')."""
    return _partir(dominio)[:2]


def plataforma(dominio: str) -> str:
    """La plataforma gratuita donde está publicado, o ''."""
    _, suf, es = _partir(dominio)
    return suf if es else ""


def intermediario(dominio: str) -> bool:
    p = dominio.split(".")
    return any(".".join(p[i:]) in _sufijos("intermediarios") for i in range(1, len(p) - 1))


def registrable(dominio: str) -> str:
    return ".".join(separar(dominio))


def leer_objetivo(texto: str) -> str:
    """Acepta un dominio o una URL y devuelve el dominio registrable."""
    texto = re.sub(r"^[a-z][a-z0-9+.-]*://", "", texto.strip(), flags=re.I)
    host = re.split(r"[/?#]", texto, maxsplit=1)[0].rsplit("@", 1)[-1].split(":")[0]
    dom = registrable(a_ascii(host))
    marca, tld = separar(dom)
    if "." not in tld and marca in ("com", "net", "org", "gob", "gov", "edu", "co"):
        raise DominioInvalido(f"«{dom}» es una terminación, no el dominio de una marca")
    return dom


def neutralizar(dominio: str) -> str:
    """empresa.com -> empresa[.]com, para que nadie le dé clic en un informe."""
    return dominio.replace(".", "[.]")
