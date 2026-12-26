"""Resultados en la terminal."""

from __future__ import annotations

from collections import Counter

from rich import box
from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from .analisis import Analisis
from .correo import ABIERTO, CERRADO, PARCIAL, Correo
from .marca import CIPHER, COLOR_NIVEL, LINEA, NOMBRE_NIVEL, PAPER, SLATE
from .riesgo import ORDEN_NIVEL, Hallazgo, agrupar
from .variantes import TECNICAS

_TECNICA_CORTA = {
    "subdominio": "subdominio", "senuelo": "señuelo", "plataforma": "plataforma", "alojado": "alojado", "imitacion": "imitación", "visual": "visual", "ortografia": "ortografía",
    "tld": "terminación", "tecleo": "tecleo", "certificado": "certificado", "bits": "un bit",
}


def _colgado(antes: Text, texto: Text) -> Table:
    """Texto largo que al partirse respeta la sangría."""
    t = Table.grid()
    t.add_column(no_wrap=True)
    t.add_column()
    t.add_row(antes, texto)
    return t


def rotulo(c: Console, texto: str, nota: str = "") -> None:
    t = Text("  ")
    t.append("▍", CIPHER)
    t.append(texto.upper(), f"bold {PAPER}")
    if nota:
        t.append(f"  {nota}", SLATE)
    c.print(t)


def medidor(puntaje: int, color: str, ancho: int = 5) -> Text:
    llenos = round(puntaje / 100 * ancho)
    t = Text()
    t.append("■" * llenos, color)
    t.append("□" * (ancho - llenos), LINEA)
    t.append(f" {puntaje:>3}", f"bold {color}")
    return t


def antiguedad(h: Hallazgo) -> str:
    d = h.dias()
    if d is None:
        return f"<{h.nuevo} días" if h.nuevo else "sin dato"
    if d < 60:
        return f"{max(d, 0)} días"
    return f"{d // 30} meses" if d < 730 else f"{d // 365} años"


def _tabla(grupos: list[list[Hallazgo]], ancho: int) -> Table:
    t = Table(box=box.SIMPLE_HEAD, border_style=LINEA, header_style=SLATE, padding=(0, 1), pad_edge=True)
    t.add_column("RIESGO", no_wrap=True)
    t.add_column("DOMINIO", overflow="fold", ratio=1)
    if ancho >= 76:
        t.add_column("TÉCNICA", no_wrap=True, style=SLATE)
    t.add_column("EDAD", no_wrap=True, justify="right")
    t.add_column("WEB", justify="center")
    t.add_column("MX", justify="center")

    def marca(h: Hallazgo, que: str, valor) -> Text:
        return Text("?", COLOR_NIVEL["medio"]) if que in h.dns.sin_saber else Text("●", CIPHER) if valor else Text("·", LINEA)

    for h, resto in ((h, len(g) - i if i == 3 else 0) for g in grupos for i, h in enumerate(g[:4] if len(g) > 4 else g)):
        if resto:  # un lote de 40 no debe tapar lo demás
            t.add_row("", Text(f"y {resto} más del mismo lote", SLATE))
            continue
        dom = Text(h.legible, PAPER)
        if h.legible != h.dominio:
            dom.append(f"\n{h.dominio}", SLATE)
        d = h.dias()
        edad = Text(antiguedad(h), COLOR_NIVEL["critico"] if h.nuevo or d is not None and d <= 90 else SLATE)
        tecnica = [_TECNICA_CORTA[h.variante.tecnica]] if ancho >= 76 else []
        t.add_row(medidor(h.puntaje, COLOR_NIVEL[h.nivel]), dom, *tecnica, edad, marca(h, "web", h.dns.a), marca(h, "correo", h.dns.mx))
    return t


def expediente(c: Console, h: Hallazgo, hermanos: list[Hallazgo] = ()) -> None:
    color = COLOR_NIVEL[h.nivel]
    t = Text("  ")
    t.append(f" {NOMBRE_NIVEL[h.nivel].upper()} ", f"bold #061128 on {color}")
    t.append(f" {h.legible}", f"bold {PAPER}")
    if hermanos:
        t.append(f"  y {len(hermanos)} más del mismo lote", SLATE)
    c.print(t)
    razones = [r for r in h.razones if r[1]]
    if hermanos:
        razones.append((0, "También: " + ", ".join(x.legible for x in hermanos[:8]) + (f" y {len(hermanos) - 8} más" if len(hermanos) > 8 else "")))
    datos = [x for x in (h.registro.registrador, f"IP {h.dns.a[0]}" if h.dns.a else "") if x]
    if h.pagina and h.pagina.titulo:
        datos.append(f"título: {h.pagina.titulo}")
    for i, (puntos, texto) in enumerate(razones):
        fin = i == len(razones) - 1 and not datos
        t = Text("  ")
        t.append("└ " if fin else "├ ", LINEA)
        t.append(f"{puntos:+4d}  " if puntos else "   ·  ", color if puntos > 0 else SLATE)
        c.print(_colgado(t, Text(texto, PAPER)))
    if datos:
        c.print(_colgado(Text("  └ ", LINEA), Text(" · ".join(datos), SLATE)))
    c.print()


def tu_dominio(c: Console, objetivo: str, correo: Correo) -> None:
    """La otra mitad: que usen el dominio verdadero en el remitente."""
    rotulo(c, "¿Pueden enviar correos con tu dominio real?", objetivo)
    color = {ABIERTO: COLOR_NIVEL["critico"], PARCIAL: COLOR_NIVEL["medio"], CERRADO: CIPHER}.get(correo.veredicto, SLATE)
    c.print(Padding(Text(correo.titular, f"bold {color}"), (0, 2)))
    for r in correo.razones:
        c.print(_colgado(Text("  · ", LINEA), Text(r, PAPER)))
    if correo.pasos:
        c.print(Padding(Text("Qué hacer, en este orden", SLATE), (0, 2)))
        for i, paso in enumerate(correo.pasos, 1):
            c.print(_colgado(Text(f"  {i} ", CIPHER), Text(paso, PAPER)))
    c.print()


def fuentes(c: Console, a: Analisis) -> None:
    rotulo(c, "Fuentes", "qué se pudo revisar y qué no")
    marcas = {"ok": ("✓", CIPHER), "parcial": ("!", COLOR_NIVEL["medio"]), "caida": ("✗", COLOR_NIVEL["critico"]), "omitida": ("–", SLATE)}
    t = Table.grid(padding=(0, 1))
    t.add_column(width=3, justify="right")
    t.add_column(no_wrap=True)
    t.add_column(ratio=1)
    for f in a.fuentes:
        s, color = marcas[f.estado]
        t.add_row(Text(s, f"bold {color}"), Text(f.nombre, PAPER), Text(f.detalle, SLATE))
    c.print(t)
    c.print()


def mostrar(c: Console, a: Analisis, minimo: str = "medio", todo: bool = False) -> None:
    cuenta = Counter(h.nivel for h in a.hallazgos)
    c.print()
    rotulo(c, "Resultado", f"{a.revisados:,} variantes revisadas · {len(a.hallazgos)} registradas")
    t = Text("  ")
    for n in ORDEN_NIVEL:
        t.append(f"{cuenta[n]}", f"bold {COLOR_NIVEL[n]}" if cuenta[n] else LINEA)
        t.append(f" {NOMBRE_NIVEL[n].lower()}   ", SLATE)
    c.print(t)
    c.print()

    visibles = [h for h in a.hallazgos if h.nivel != "propio" and (todo or ORDEN_NIVEL.index(h.nivel) <= ORDEN_NIVEL.index(minimo))]
    grupos = [[h] for h in visibles] if todo else agrupar(visibles)[:25]
    if visibles:
        c.print(_tabla(grupos, c.width))
        primeros = agrupar([h for h in visibles if h.nivel in ("critico", "alto")])[:5]
        if primeros:
            rotulo(c, "Revisa primero", "por qué están arriba")
            c.print()
            for h, *hermanos in primeros:
                expediente(c, h, hermanos)
    else:
        c.print(Text(f"  Nada de riesgo {NOMBRE_NIVEL[minimo].lower()} o mayor en lo que se pudo revisar.", PAPER))
        c.print()

    ocultos = len(a.hallazgos) - cuenta["propio"] - sum(map(len, grupos))
    if ocultos > 0 and not todo:
        c.print(Text(f"  {ocultos} más sin mostrar. Usa --todo para verlos.", SLATE))
        c.print()

    propios = [h for h in a.hallazgos if h.nivel == "propio"]
    if propios:
        rotulo(c, "Parecen de la marca", "registros defensivos; confírmalos con ella")
        for h in propios if todo else propios[:6]:
            t = Text(f"    {h.legible}", PAPER)
            t.append(f"  {h.razones[0][1].split(': ', 1)[-1].split('. ')[0]}", SLATE)
            c.print(t)
        if len(propios) > 6 and not todo:
            c.print(Text(f"    y {len(propios) - 6} más", SLATE))
        c.print()

    tu_dominio(c, a.objetivo, a.correo)
    fuentes(c, a)
    c.print(Padding(Text("El puntaje dice qué revisar primero. No prueba fraude: confirma antes de actuar.", SLATE), (0, 2)))
    c.print()


def tecnicas(c: Console) -> None:
    for k, v in TECNICAS.items():
        t = Text(f"  {_TECNICA_CORTA[k]:<14}", CIPHER)
        t.append(v, PAPER)
        c.print(t)
