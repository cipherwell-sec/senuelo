"""Páginas en plataformas gratuitas: «empresa-login.vercel.app».

No necesitan dominio propio ni dejan rastro en los certificados, así que hay que
pedir la página para saber si existe. Por eso solo se hace con --web.
"""

from __future__ import annotations

import secrets
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from . import web
from .dominio import datos
from .variantes import Variante, nombres_en_plataforma


def cuantas(marca: str) -> int:
    return len(datos("plataformas.toml")["por_web"]) * len(nombres_en_plataforma(marca))


def _huella(p: web.Pagina) -> tuple:
    return p.estado, p.codigo, p.titulo


def sondear(marca: str, dic: dict[str, tuple[str, int]], conocidos=(), paso=None) -> tuple[dict[str, tuple[Variante, web.Pagina]], list[str]]:
    """Devuelve lo que está publicado y las plataformas que no se pudieron revisar."""
    sufijos = datos("plataformas.toml")["por_web"]
    out: dict[str, tuple[Variante, web.Pagina]] = {}
    fallas: Counter[str] = Counter()
    nombres = nombres_en_plataforma(marca)

    with ThreadPoolExecutor(32) as ex:
        # Así contesta cada plataforma cuando el nombre está libre.
        libres = dict(zip(sufijos, ex.map(lambda s: _huella(web.revisar(f"zq{secrets.token_hex(8)}.{s}", marca)), sufijos)))

        def uno(x: tuple[str, str, str]) -> None:
            suf, etiqueta, w = x
            host = f"{etiqueta}.{suf}"
            if host not in conocidos:
                p = web.revisar(host, marca)
                if p.estado != "ok" or p.codigo == 429 or p.codigo >= 500:
                    fallas[suf] += 1
                elif not p.no_esta and _huella(p) != libres[suf]:
                    out[host] = Variante(host, "plataforma", w, *(dic.get(w, ("", 0)))), p
            if paso:
                paso()

        list(ex.map(uno, [(s, e, w) for e, w in nombres for s in sufijos]))
    return out, [s for s in sufijos if libres[s][0] != "ok" or fallas[s] > len(nombres) // 2]
