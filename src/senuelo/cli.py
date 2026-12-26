"""Línea de comandos."""

from __future__ import annotations

import argparse
import io
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.progress import BarColumn, Progress, ProgressColumn, SpinnerColumn, TextColumn
from rich.text import Text

from . import __version__, exportar
from .analisis import Opciones, analizar, nombres_paises
from .dominio import DominioInvalido, a_ascii, datos, leer_objetivo, registrable
from .marca import CIPHER, COLOR_NIVEL, LINEA, PAPER, SIGNAL, SLATE, banner
from .resolucion import DNSCaido, leer_servidores
from .salida import mostrar, rotulo
from .variantes import NOMBRE_PERFIL, PERFILES, generar, paises_de

_EJEMPLOS = """ejemplos:
  senuelo empresa.com.mx
  senuelo empresa.com --pais mx,co,pe --perfil profundo
  senuelo empresa.com.mx --html informe.html --json datos.json
  senuelo empresa.com.mx --json - | jq '.hallazgos[] | select(.nivel=="critico")'
"""


class _Conteo(ProgressColumn):
    def render(self, tarea) -> Text:
        return Text(f"{int(tarea.completed):,}/{int(tarea.total):,}" if tarea.total else "", SLATE)


class Avance:
    def __init__(self, p: Progress):
        self.p, self.t = p, None

    def fase(self, texto: str, total: int | None = None) -> None:
        self._cierra()
        self.t = self.p.add_task(texto, total=total)

    def paso(self) -> None:
        self.p.advance(self.t)

    def _cierra(self) -> None:
        if self.t is not None:
            tarea = self.p.tasks[-1]
            total = tarea.total or 1
            self.p.update(self.t, total=total, completed=total)


def _parser() -> argparse.ArgumentParser:
    class Formato(argparse.RawDescriptionHelpFormatter):
        def __init__(self, prog):
            super().__init__(prog, max_help_position=30)

    p = argparse.ArgumentParser("senuelo", description="Encuentra dominios registrados que se hacen pasar por una marca en Latinoamérica.",
                                epilog=_EJEMPLOS, formatter_class=Formato, add_help=False)
    p.add_argument("dominio", help="dominio oficial de la marca (empresa.com.mx)")
    g = p.add_argument_group("qué buscar")
    g.add_argument("--pais", metavar="mx,co", help="países cuyos señuelos se prueban (por defecto, el del dominio)")
    g.add_argument("--perfil", choices=PERFILES, default="normal", help="cuántas variantes probar (por defecto: normal)")
    g.add_argument("--palabras", metavar="ARCHIVO", type=Path, help="palabras tuyas, una por línea: productos, filiales, campañas")
    g.add_argument("--propios", metavar="a.com,b.mx", help="otros dominios oficiales de la marca, para no confundirlos")
    g.add_argument("--web", action="store_true", help="visitar los sitios encontrados y probar plataformas gratuitas; verán tu IP")
    g.add_argument("--sin-certificados", action="store_true", help="no consultar crt.sh")
    g.add_argument("--sin-listas", action="store_true", help="no bajar las listas de dominios nuevos y de phishing (75 MB)")
    g.add_argument("--dns", metavar="IP,IP", help="servidores DNS a usar, o «sistema» para el de tu red")
    g = p.add_argument_group("resultados")
    g.add_argument("--minimo", choices=("critico", "alto", "medio", "bajo"), default="medio", help="riesgo mínimo que se muestra (por defecto: medio)")
    g.add_argument("--todo", action="store_true", help="mostrar todo, sin recortes")
    g.add_argument("--json", metavar="ARCHIVO", help="guardar en JSON ( - para la salida estándar)")
    g.add_argument("--csv", metavar="ARCHIVO", type=Path, help="guardar en CSV")
    g.add_argument("--html", metavar="ARCHIVO", type=Path, help="guardar un informe HTML en un solo archivo")
    g = p.add_argument_group("otros")
    g.add_argument("--solo-lista", action="store_true", help="imprimir las variantes sin consultar nada")
    g.add_argument("--sin-animacion", action="store_true", help="banner quieto")
    g.add_argument("--sin-banner", action="store_true", help="sin banner")
    g.add_argument("--version", action="version", version=f"senuelo {__version__}", help="mostrar la versión")
    g.add_argument("-h", "--help", action="help", help="mostrar esta ayuda")
    p._positionals.title = "objetivo"
    p.usage = "senuelo DOMINIO [opciones]"
    return p


def _leer_palabras(ruta: Path) -> tuple[str, ...]:
    out = []
    for linea in ruta.read_text("utf-8").splitlines():
        w = re.sub(r"\s+", "", linea.split("#", 1)[0]).lower()
        if w:
            a_ascii(f"{w}.com")  # valida
            out.append(w)
    return tuple(dict.fromkeys(out))


def _salida_utf8() -> None:
    """En Windows, la salida que va a un archivo o a otro programa usa una codificación sin «⣀» ni letras cirílicas."""
    for s in (sys.stdout, sys.stderr):
        if isinstance(s, io.TextIOWrapper) and not s.isatty():
            s.reconfigure(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    _salida_utf8()
    p = _parser()
    ns = p.parse_args(argv)
    # Con --json - o --solo-lista, la salida estándar queda limpia para otros programas.
    c = Console(stderr=ns.json == "-" or ns.solo_lista, highlight=False)
    try:
        objetivo = leer_objetivo(ns.dominio)
        extra = _leer_palabras(ns.palabras) if ns.palabras else ()
        propios = tuple(registrable(a_ascii(x)) for x in (ns.propios or "").split(",") if x.strip())
        servidores = leer_servidores(ns.dns)
    except DominioInvalido as e:
        p.error(str(e))
    except (OSError, UnicodeDecodeError) as e:
        p.error(f"no se pudo leer {ns.palabras}: {e}")
    except ValueError:
        p.error(f"--dns espera direcciones IP o «sistema», no «{ns.dns}»")
    disponibles = datos("senuelos.toml")["pais"]
    paises = [x.strip().lower() for x in ns.pais.split(",") if x.strip()] if ns.pais else paises_de(objetivo)
    if malos := [x for x in paises if x not in disponibles]:
        p.error(f"país no disponible: {', '.join(malos)}. Hay: {', '.join(disponibles)}")
    # Que una ruta mala falle ahora y no después de dos minutos de consultas.
    for ruta in filter(None, (ns.csv, ns.html, Path(ns.json) if ns.json and ns.json != "-" else None)):
        if not ruta.absolute().parent.is_dir():
            p.error(f"no existe la carpeta {ruta.absolute().parent}")

    if ns.solo_lista:
        print("\n".join(sorted(generar(objetivo, paises, ns.perfil, extra))))
        return 0

    if not ns.sin_banner:
        banner(c, animar=not ns.sin_animacion)
    rotulo(c, "Objetivo")
    t = Text("  ")
    t.append(objetivo, f"bold {CIPHER}")
    t.append(f"   {nombres_paises(paises)} · perfil {NOMBRE_PERFIL[ns.perfil]}", SLATE)
    c.print(t)
    if not paises:
        c.print(Padding(Text("El dominio no dice de qué país es. Con --pais mx la búsqueda es más completa.", SLATE), (0, 2)))
    c.print()

    op = Opciones(paises, ns.perfil, extra, servidores, not ns.sin_certificados, not ns.sin_listas, propios, ns.web)
    columnas = (TextColumn(" "), SpinnerColumn("dots", style=CIPHER, finished_text=Text("✓", CIPHER)),
                TextColumn("{task.description}", style=PAPER),
                BarColumn(18, style=LINEA, complete_style=CIPHER, finished_style=CIPHER, pulse_style=SIGNAL), _Conteo())
    try:
        with Progress(*columnas, console=c) as barra:
            a = analizar(objetivo, op, av := Avance(barra))
            av._cierra()
    except DNSCaido as e:
        c.print(Text(f"  {e}", COLOR_NIVEL["critico"]))
        return 1
    except KeyboardInterrupt:
        c.print(Text("\n  Cancelado.", SLATE))
        return 130

    if not a.original.existe:
        c.print(Text(f"\n  Ojo: {objetivo} no aparece registrado. ¿Está bien escrito?", COLOR_NIVEL["alto"]))
    mostrar(c, a, ns.minimo, ns.todo)

    if ns.json == "-":
        # PowerShell vuelve a interpretar lo que recibe: en ASCII puro no hay nada que pueda dañar.
        sys.stdout.write(exportar.a_json(a, ascii=sys.platform == "win32"))
    for ruta, hacer in ((Path(ns.json) if ns.json and ns.json != "-" else None, exportar.a_json), (ns.csv, exportar.a_csv), (ns.html, exportar.a_html)):
        if ruta:
            ruta.write_bytes(hacer(a).encode())  # write_text cambiaría los saltos de línea en Windows
            c.print(Text(f"  Guardado: {ruta}", SLATE), soft_wrap=True)
    return 0
