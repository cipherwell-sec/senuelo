"""Identidad de Cipherwell en la terminal: paleta, banner y la firma de decodificación."""

from __future__ import annotations

import random
import time

from rich.console import Console
from rich.live import Live
from rich.text import Text

from . import __version__
from .arte import ISOTIPO, ISOTIPO_TONO, PALABRA

CIPHER, SIGNAL, PAPER, SLATE, LINEA = "#0FB5AE", "#6EE7E0", "#F3F6F8", "#8296B0", "#2A4470"

# Escala de severidad del kit de informes, en sus variantes para fondo oscuro.
COLOR_NIVEL = {"critico": "#FF6B6B", "alto": "#F7A44C", "medio": "#F2D06B", "bajo": "#6EC1F0", "propio": CIPHER}
NOMBRE_NIVEL = {"critico": "Crítico", "alto": "Alto", "medio": "Medio", "bajo": "Bajo", "propio": "Propio"}

_CIFRA = "01<>/\\|=+*#%&@$?ABCDEF"
_LEMA = ("Dominios que se hacen pasar por tu marca.", "Señuelos en español, país por país.")


def _cifrado(texto: str, avance: float, azar: random.Random, estilo: str) -> Text:
    """El texto llega cifrado y se resuelve de izquierda a derecha."""
    t, listo = Text(), int(len(texto) * avance)
    for i, c in enumerate(texto):
        if i < listo or c == " ":
            t.append(c, estilo)
        else:
            t.append(azar.choice(_CIFRA), SIGNAL if i < listo + 4 else LINEA)
    return t


def _cuadro(ancho: int, avance: float, azar: random.Random) -> Text:
    lado = [Text(), Text(), _cifrado("CIPHERWELL · OSINT DEFENSIVO", avance, azar, CIPHER), Text()]
    lado += [Text(p, f"bold {PAPER}") for p in PALABRA]
    lado += [Text(), Text(_LEMA[0], PAPER), Text(_LEMA[1], SLATE), _cifrado(f"v{__version__} · código abierto", avance, azar, SLATE)]

    salida = Text()
    con_isotipo = ancho >= 76
    for i in range(len(ISOTIPO)):
        derecha = lado[i] if i < len(lado) else Text()
        if con_isotipo:
            salida.append("  ")
            for c, tono in zip(ISOTIPO[i], ISOTIPO_TONO[i]):
                salida.append(c, CIPHER if tono == "t" else PAPER)
            salida.append("   ")
        elif i < 2:
            continue
        else:
            salida.append("  ")
        salida.append_text(derecha)
        salida.append("\n")
    return salida


def banner(c: Console, animar: bool = True) -> None:
    azar = random.Random(0)
    c.print()
    if animar and c.is_terminal and not c.no_color:
        # 0.8 s, una sola vez y desacelerando: la regla de movimiento de la marca.
        with Live(_cuadro(c.width, 0, azar), console=c, refresh_per_second=30, transient=True) as vivo:
            inicio = time.monotonic()
            while (t := (time.monotonic() - inicio) / 0.8) < 1:
                vivo.update(_cuadro(c.width, 1 - (1 - t) ** 3, azar))
                time.sleep(1 / 30)
    c.print(_cuadro(c.width, 1, azar), end="")
    c.print()
