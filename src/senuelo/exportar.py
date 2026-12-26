"""JSON, CSV y HTML."""

from __future__ import annotations

import base64
import csv
import io
import json
from collections import Counter
from functools import lru_cache
from html import escape
from importlib.resources import files

from . import __version__
from .analisis import Analisis, nombres_paises
from .dominio import neutralizar
from .marca import NOMBRE_NIVEL
from .riesgo import ORDEN_NIVEL, Hallazgo, agrupar
from .variantes import NOMBRE_PERFIL, TECNICAS

_MESES = "enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre diciembre".split()


def _fila(h: Hallazgo) -> dict:
    d = {
        "dominio": h.dominio, "legible": h.legible, "nivel": h.nivel, "puntaje": h.puntaje,
        "tecnica": h.variante.tecnica, "palabra": h.variante.palabra, "categoria": h.variante.categoria,
        "registrado": h.registro.fecha.isoformat() if h.registro.fecha else None,
        "registrador": h.registro.registrador, "consulta_registro": h.registro.estado,
        "ip": h.dns.a, "correo": h.dns.mx, "dns": h.dns.ns, "dns_roto": h.dns.rota, "sin_comprobar": list(h.dns.sin_saber),
        "comodin": h.dns.comodin, "reportado": h.reportado, "nuevo_dias_max": h.nuevo or None, "lote": h.lote, "en_certificados": h.en_certificados, "primer_certificado": h.cert_desde.isoformat() if h.cert_desde else None,
        "razones": [{"puntos": p, "texto": t} for p, t in h.razones],
    }
    if h.pagina:
        d["web"] = {**vars(h.pagina), "retirada": h.pagina.retirada}
    return d


def a_json(a: Analisis, ascii: bool = False) -> str:
    return json.dumps({
        "herramienta": "senuelo", "version": __version__, "objetivo": a.objetivo, "fecha": a.inicio.isoformat(timespec="seconds"),
        "paises": a.opciones.paises, "perfil": a.opciones.perfil, "variantes_revisadas": a.revisados,
        "correo_propio": vars(a.correo),
        "fuentes": [vars(f) for f in a.fuentes], "hallazgos": [_fila(h) for h in a.hallazgos],
    }, ensure_ascii=ascii, indent=2) + "\n"


def a_csv(a: Analisis) -> str:
    campos = ["dominio", "legible", "nivel", "puntaje", "tecnica", "palabra", "registrado", "registrador", "ip", "correo", "razones"]
    f = io.StringIO()
    w = csv.writer(f)
    w.writerow(campos)
    for h in a.hallazgos:
        d = _fila(h)
        d["ip"], d["correo"] = " ".join(d["ip"]), " ".join(d["correo"])
        d["razones"] = "; ".join(r["texto"] for r in d["razones"])
        celdas = ["" if d[c] is None else str(d[c]) for c in campos]
        # Un registrador llamado «=HYPERLINK(…)» no debe ejecutarse al abrir la hoja.
        w.writerow(["'" + c if c[:1] in ("=", "+", "-", "@", "\t") else c for c in celdas])
    return "\ufeff" + f.getvalue()  # sin esta marca, Excel en Windows muestra «dÃ­as» en lugar de «días»


@lru_cache
def _b64(ruta: str) -> str:
    return base64.b64encode((files("senuelo") / "datos" / ruta).read_bytes()).decode()


def _css() -> str:
    caras = "".join(
        f"@font-face{{font-family:'{fam}';font-weight:{peso};font-display:swap;src:url(data:font/woff2;base64,{_b64('fuentes/' + arch)}) format('woff2')}}"
        for fam, peso, arch in (("Fraunces", "550", "Fraunces-550.woff2"), ("Inter", "100 900", "Inter-var.woff2"),
                                ("IBM Plex Mono", "400", "IBMPlexMono-400.woff2"), ("IBM Plex Mono", "600", "IBMPlexMono-600.woff2")))
    return caras + (files("senuelo") / "datos" / "informe.css").read_text("utf-8")


def _si_no(h: Hallazgo, que: str) -> str:
    if que in h.dns.sin_saber:
        return "Sin comprobar"
    return "Sí" if (h.dns.a if que == "web" else h.dns.mx) else "No"


def _tarjeta(h: Hallazgo, hermanos: list[Hallazgo]) -> str:
    e = escape
    razones = "".join(f"<li><span class='pt'>{f'{p:+d}' if p else '·'}</span>{e(t)}</li>" for p, t in h.razones)
    if hermanos:
        razones += f"<li><span class='pt'>·</span>También: {e(neutralizar(', '.join(x.legible for x in hermanos)))}</li>"
    datos = [("Técnica", TECNICAS[h.variante.tecnica]), ("Alta", h.registro.fecha.isoformat() if h.registro.fecha else "Sin dato"),
             ("Registrador", h.registro.registrador or "Sin dato"), ("IP", ", ".join(h.dns.a[:3]) or "Ninguna"),
             ("Correo", neutralizar(", ".join(h.dns.mx[:2])) or "No recibe")]
    if h.pagina and h.pagina.estado == "ok":
        datos.append(("Página", h.pagina.titulo or f"Sin título (HTTP {h.pagina.codigo})"))
    dl = "".join(f"<div><dt>{e(k)}</dt><dd>{e(v)}</dd></div>" for k, v in datos)
    return (f"<article class='ficha n-{h.nivel}'><header><span class='nivel'>{NOMBRE_NIVEL[h.nivel]}</span>"
            f"<h3>{e(neutralizar(h.legible))}</h3><span class='pj'>{h.puntaje}</span></header>"
            f"<ul>{razones}</ul><dl>{dl}</dl></article>")


def _correo_propio(a: Analisis) -> str:
    c, e = a.correo, escape
    clase = {"abierto": "n-critico", "parcial": "n-medio", "cerrado": "n-propio"}.get(c.veredicto, "n-bajo")
    pasos = f"<h3>Qué hacer, en este orden</h3><ol>{''.join(f'<li>{e(p)}</li>' for p in c.pasos)}</ol>" if c.pasos else ""
    registros = "".join(f"<div><dt>{k}</dt><dd><code>{e(v)}</code></dd></div>" for k, v in (("DMARC", c.dmarc or "No hay"), ("SPF", c.spf or "No hay"),
                        ("MX", "Sin respuesta" if c.mx is None else ", ".join(c.mx) or "No hay")))
    return (f"<section><h2>¿Pueden enviar correos con el dominio real?</h2><div class='real {clase}'><p class='veredicto'>{e(c.titular)}</p>"
            f"<ul>{''.join(f'<li>{e(r)}</li>' for r in c.razones)}</ul>{pasos}<dl>{registros}</dl></div></section>")


def a_html(a: Analisis) -> str:
    e = escape
    cuenta = Counter(h.nivel for h in a.hallazgos)
    urgentes = [h for h in a.hallazgos if h.nivel in ("critico", "alto")]
    propios = [h for h in a.hallazgos if h.nivel == "propio"]
    fecha = f"{a.inicio.day} de {_MESES[a.inicio.month - 1]} de {a.inicio.year}"
    logo = f"data:image/svg+xml;base64,{_b64('cipherwell-horizontal-negativo.svg')}"

    if urgentes:
        n = len(urgentes)
        lectura = (f"{'Un dominio registrado merece' if n == 1 else f'{n} dominios registrados merecen'} revisión pronta. "
                   "Abajo está cada uno con las razones de su puntaje.")
    else:
        lectura = "Ningún dominio registrado llegó a riesgo alto en las fuentes que respondieron."
    conteo = "".join(f"<li class='n-{n}'><b>{cuenta[n]}</b><span>{NOMBRE_NIVEL[n]}</span></li>" for n in ORDEN_NIVEL)

    filas = "".join(
        f"<tr class='n-{h.nivel}'><td><span class='nivel'>{NOMBRE_NIVEL[h.nivel]}</span></td><td class='num'>{h.puntaje}</td>"
        f"<td class='dom'>{e(neutralizar(h.legible))}</td><td>{e(TECNICAS[h.variante.tecnica])}</td>"
        f"<td class='num'>{h.registro.fecha.isoformat() if h.registro.fecha else '—'}</td>"
        f"<td>{_si_no(h, 'web')}</td><td>{_si_no(h, 'correo')}</td></tr>"
        for h in a.hallazgos if h.nivel != "propio")
    tabla = (f"<section><h2>Todos los dominios registrados</h2><div class='rueda'><table><thead><tr><th>Riesgo</th><th>Puntaje</th><th>Dominio</th>"
             f"<th>Técnica</th><th>Alta</th><th>Web</th><th>Correo</th></tr></thead><tbody>{filas}</tbody></table></div></section>") if filas else ""
    fichas = f"<section><h2>Revisa primero</h2><div class='fichas'>{''.join(_tarjeta(h, hermanos) for h, *hermanos in agrupar(urgentes))}</div></section>" if urgentes else ""
    lista = "".join(f"<li><code>{e(neutralizar(h.legible))}</code> {e(h.razones[0][1].split(': ', 1)[-1].split('. ')[0])}</li>" for h in propios)
    de_marca = (f"<section><h2>Parecen de la propia marca</h2><p>Tienen señales de ser registros defensivos. Confírmalos con quien administra los dominios.</p>"
                f"<ul class='propios'>{lista}</ul></section>") if propios else ""
    estados = {"ok": "Completa", "parcial": "Parcial", "caida": "No respondió", "omitida": "No se usó"}
    fuentes = "".join(f"<tr class='f-{f.estado}'><td>{e(f.nombre)}</td><td>{estados[f.estado]}</td><td>{e(f.detalle)}</td></tr>" for f in a.fuentes)

    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:">
<title>Dominios parecidos a {e(a.objetivo)}</title><style>{_css()}</style></head><body>
<header class="portada"><div class="ancho">
<p class="rotulo">Suplantación de dominios</p>
<h1>{e(a.objetivo)}</h1>
<p class="lectura">{lectura}</p>
<ul class="conteo">{conteo}</ul>
<p class="datos">{fecha} · {a.revisados:,} variantes revisadas · {e(nombres_paises(a.opciones.paises))} · perfil {NOMBRE_PERFIL[a.opciones.perfil]}</p>
</div></header>
<main class="ancho">{fichas}{_correo_propio(a)}{tabla}{de_marca}
<section><h2>Fuentes consultadas</h2><div class="rueda"><table><thead><tr><th>Fuente</th><th>Estado</th><th>Detalle</th></tr></thead><tbody>{fuentes}</tbody></table></div>
<p class="nota">El puntaje ordena qué revisar primero; no prueba que haya fraude. Los dominios van escritos con [.] para que nadie los abra por accidente.</p></section>
</main>
<footer><div class="ancho"><img src="{logo}" alt="Cipherwell"><p>Generado automáticamente con Señuelo {__version__}, herramienta abierta de Cipherwell. No es un dictamen de Cipherwell.</p></div></footer>
</body></html>
"""
