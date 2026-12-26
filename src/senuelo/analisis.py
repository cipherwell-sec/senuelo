"""El recorrido completo: generar, resolver, enriquecer y puntuar."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from . import certificados, correo, listas, plataformas, web
from .dominio import datos, plataforma, registrable, separar
from .registro import Consultor, Registro
from .resolucion import Huella, resolver
from .riesgo import ORDEN_NIVEL, Hallazgo, evaluar, marcar_lotes
from .variantes import Variante, clasificar, generar, palabras, parecidas


@dataclass
class Fuente:
    nombre: str
    estado: str  # ok · parcial · caida · omitida
    detalle: str


@dataclass
class Opciones:
    paises: list[str]
    perfil: str = "normal"
    extra: tuple[str, ...] = ()
    dns: list[str] | None = None
    con_certificados: bool = True
    con_listas: bool = True
    propios: tuple[str, ...] = ()
    con_web: bool = False
    tope_registro: int = 150
    tope_web: int = 400


@dataclass
class Analisis:
    objetivo: str
    opciones: Opciones
    inicio: datetime
    revisados: int = 0
    original: Huella = field(default_factory=Huella)
    registro_original: Registro = field(default_factory=Registro)
    correo: correo.Correo = field(default_factory=correo.Correo)
    hallazgos: list[Hallazgo] = field(default_factory=list)
    fuentes: list[Fuente] = field(default_factory=list)


class SinAvance:
    """Interfaz de avance que no muestra nada (para usar Señuelo como biblioteca)."""

    def fase(self, texto: str, total: int | None = None): ...
    def paso(self): ...


def analizar(objetivo: str, op: Opciones, avance=None) -> Analisis:
    av = avance or SinAvance()
    a = Analisis(objetivo, op, datetime.now().astimezone())
    marca = separar(objetivo)[0]
    variantes = generar(objetivo, op.paises, op.perfil, op.extra)

    dic = palabras(op.paises, "profundo", op.extra)

    with ThreadPoolExecutor(4) as segundo_plano:
        espera_ct = segundo_plano.submit(certificados.buscar, objetivo) if op.con_certificados else None
        espera_lista = segundo_plano.submit(listas.cargar) if op.con_listas else None
        espera_nuevos = segundo_plano.submit(listas.nuevos, marca, 7 if op.perfil == "rapido" else 28) if op.con_listas else None
        espera_correo = segundo_plano.submit(correo.revisar, objetivo, op.dns)

        av.fase("Buscando cuáles están registrados", len(variantes))
        huellas, servicio = resolver([objetivo, *variantes], op.dns, av.paso)
        a.original = huellas.pop(objetivo)

        a.correo = espera_correo.result()
        if any(e and not e.done() for e in (espera_ct, espera_lista, espera_nuevos)):
            av.fase("Leyendo dominios nuevos y certificados")
        ct = espera_ct.result() if espera_ct else certificados.Certificados("omitido", "desactivada con --sin-certificados")
        lista = espera_lista.result() if espera_lista else listas.Lista("omitida", "desactivada con --sin-listas")
        recientes = espera_nuevos.result() if espera_nuevos else listas.Nuevos("omitida", "desactivada con --sin-listas")

    # Lo que otras fuentes vieron y no estaba entre las variantes.
    imitaciones = parecidas(objetivo)
    en_lista = listas.buscar(lista, marca, imitaciones)
    nuevos, reportados, vistos = _reunir(objetivo, dic, ct, en_lista, recientes.dominios, imitaciones)
    nuevos = {d: v for d, v in nuevos.items() if d not in variantes}
    nuevos, recorte = _recortar(nuevos, reportados)
    ya_no_existen = 0
    if nuevos:
        av.fase("Comprobando los que vieron otras fuentes", len(nuevos))
        mas = resolver(list(nuevos), op.dns, av.paso, vistos=True)[0]
        for d, h in mas.items():
            # Un subdominio que no lleva a ningún lado no está «registrado»: ya lo quitaron.
            if h.existe and variantes_ajenas(nuevos[d]) and not (h.a or h.mx or h.sin_saber):
                h.existe = False
        ya_no_existen = sum(h.existe is False for h in mas.values())
        huellas |= mas
        variantes |= nuevos
    reportados |= variantes.keys() & lista.dominios

    paginas: dict[str, web.Pagina] = {}
    sin_revisar: list[str] = []
    if op.con_web:
        av.fase("Probando plataformas gratuitas", plataformas.cuantas(marca))
        activos = {d for d, h in huellas.items() if h.existe}
        publicadas, sin_revisar = plataformas.sondear(marca, dic, activos, av.paso)
        if publicadas:
            huellas |= resolver(list(publicadas), op.dns, vistos=True)[0]
        for d, (v, p) in publicadas.items():
            variantes[d], paginas[d], huellas[d].existe = v, p, True
    a.revisados = len(variantes)

    hs = [Hallazgo(variantes[d], h, cert_desde=vistos.get(d), en_certificados=d in vistos, reportado=d in reportados, nuevo=recientes.dominios.get(d, 0), pagina=paginas.get(d))
          for d, h in huellas.items() if h.existe]
    for h in hs:
        evaluar(h, objetivo, a.original, a.registro_original, propios=op.propios)
    hs.sort(key=lambda h: (-h.puntaje, h.dominio))

    # Fecha y registrador, empezando por los de mayor puntaje.
    ajenos = [h for h in hs if h.nivel != "propio"]
    elegidos = [h for h in ajenos if not plataforma(h.dominio)][: op.tope_registro]
    con_ficha = list(dict.fromkeys([objetivo, *(registrable(h.dominio) for h in elegidos)]))
    av.fase("Consultando fecha y registrador", len(con_ficha))
    consultor = Consultor()
    consultor.preparar(con_ficha)
    registros = consultor.todos(con_ficha, av.paso)
    a.registro_original = registros[objetivo]
    for h in hs:
        h.registro = registros.get(registrable(h.dominio), Registro())

    if op.con_web:
        con_ip = [h for h in ajenos if h.dns.a and not h.pagina][: op.tope_web]
        av.fase("Visitando los sitios sospechosos", len(con_ip))

        def visitar(h: Hallazgo) -> None:
            h.pagina = web.revisar(h.dominio, marca)
            av.paso()

        with ThreadPoolExecutor(24) as ex:
            list(ex.map(visitar, con_ip))

    marcar_lotes(hs)
    for h in hs:
        evaluar(h, objetivo, a.original, a.registro_original, propios=op.propios)
    a.hallazgos = sorted(hs, key=lambda h: (ORDEN_NIVEL.index(h.nivel), -h.puntaje, h.dominio))
    a.fuentes = _fuentes(a, huellas, servicio, ct, recorte, registros, len(elegidos), lista, len(en_lista), recientes, ya_no_existen, sin_revisar)
    return a


def variantes_ajenas(v: Variante) -> bool:
    return v.tecnica in ("plataforma", "alojado", "subdominio")


def _reunir(objetivo: str, dic, ct, en_lista: dict[str, str], recientes: dict[str, int], imitaciones: dict[str, str]):
    """Junta certificados, dominios nuevos y reportes: nombre recortado -> variante, cuáles están reportados y desde cuándo tienen certificado."""
    nuevos: dict[str, Variante] = {}
    reportados: set[str] = set()
    vistos: dict = {}
    for host, imitacion in [*((h, "") for h in ct.vistos), *((h, "") for h in recientes), *en_lista.items()]:
        v = clasificar(host, objetivo, dic, imitaciones.get(imitacion, ""), imitacion)
        if v is None:
            continue
        nuevos.setdefault(v.dominio, v)
        if host in en_lista:
            reportados.add(v.dominio)
        if host in ct.vistos:
            vistos[v.dominio] = min(filter(None, (vistos.get(v.dominio), ct.vistos[host])), default=None)
    return nuevos, reportados, vistos


def _recortar(nuevos: dict[str, Variante], reportados: set[str], tope: int = 1500, por_sitio: int = 3) -> tuple[dict[str, Variante], int]:
    """Lo reportado y lo más parecido primero; de un mismo sitio, pocos: con tres ya se entiende."""
    orden = {"subdominio": 0, "senuelo": 1, "plataforma": 1, "certificado": 2}
    out: dict[str, Variante] = {}
    veces: Counter[str] = Counter()
    for d, v in sorted(nuevos.items(), key=lambda x: (x[0] not in reportados, orden.get(x[1].tecnica, 3), x[0])):
        base = registrable(d)
        if veces[base] < por_sitio and len(out) < tope:
            out[d] = v
            veces[base] += 1
    return out, sum(veces[registrable(d)] == 0 for d in nuevos)


def _fuente_registro(n: Counter, fuera: int) -> Fuente:
    """«No existe» y «sin fecha» también son respuestas: solo es falla si nadie contestó."""
    partes = [f"{n['ok']} con fecha de alta"]
    for estado, texto in (("sin_fecha", "sin fecha publicada"), ("no_encontrado", "sin aparecer en el registro"),
                          ("sin_servidor", "en países sin consulta pública"), ("error", "sin respuesta")):
        if n[estado]:
            partes.append(f"{n[estado]} {texto}")
    if fuera > 0:
        partes.append(f"{fuera} de menor puntaje sin consultar")
    if n["ok"] + n["sin_fecha"] + n["no_encontrado"]:
        estado = "parcial" if n["error"] else "ok"
    else:
        estado = "caida" if n["error"] else "omitida"
    return Fuente("RDAP y WHOIS", estado, "; ".join(partes))


def _fuentes(a: Analisis, huellas, servicio: str, ct, recorte: int, registros, elegidos: int,
             lista, en_lista: int, recientes, ya_no_existen: int, sin_revisar: list[str]) -> list[Fuente]:
    out = []
    dudas = sum(h.existe is None for h in huellas.values())
    incompletos = sum(bool(h.sin_saber) for h in huellas.values())
    detalle = f"{len(huellas):,} dominios por {servicio}"
    if dudas:
        detalle += f"; {dudas} sin respuesta, podrían existir"
    if incompletos:
        detalle += f"; {incompletos} con web o correo sin comprobar"
    out.append(Fuente("DNS", "parcial" if dudas or incompletos else "ok", detalle))

    fuera = sum(h.nivel != "propio" and not plataforma(h.dominio) for h in a.hallazgos) - elegidos
    out.append(_fuente_registro(Counter(r.estado for r in registros.values()), fuera))

    if ct.estado in ("ok", "copia"):
        detalle = f"{len(ct.vistos):,} nombres con la marca" + (f"; {recorte} sitios sin revisar por volumen" if recorte > 0 else "") + (f". {ct.detalle}" if ct.detalle else "")
        out.append(Fuente("Certificados", "parcial" if recorte > 0 or ct.estado == "copia" else "ok", detalle))
    elif ct.estado == "caido":
        out.append(Fuente("Certificados", "caida", f"{ct.detalle}. Faltan los dominios que solo se ven ahí: repite más tarde"))
    else:
        out.append(Fuente("Certificados", "omitida", ct.detalle))

    if recientes.revisados:
        detalle = f"{len(recientes.dominios)} con la marca entre {recientes.revisados:,} registrados en las últimas semanas"
        out.append(Fuente("Dominios nuevos", recientes.estado, detalle + (f". {recientes.detalle}" if recientes.detalle else "")))
    else:
        out.append(Fuente("Dominios nuevos", recientes.estado, recientes.detalle))
    if lista.dominios:
        detalle = f"{en_lista} coincidencia{'' if en_lista == 1 else 's'} entre {len(lista.dominios):,} de {listas.NOMBRE}" + (f". {lista.detalle}" if lista.detalle else "")
        out.append(Fuente("Phishing reportado", lista.estado, detalle))
    else:
        out.append(Fuente("Phishing reportado", lista.estado, lista.detalle))
    if ya_no_existen:
        out[0].detalle += f"; {ya_no_existen} que vieron otras fuentes ya no existen"

    if a.opciones.con_web:
        mal = f": sin respuesta de {', '.join(sin_revisar)}" if sin_revisar else ""
        n_pl = len(datos("plataformas.toml")["por_web"])
        out.append(Fuente("Plataformas gratuitas", "parcial" if sin_revisar else "ok", f"{n_pl - len(sin_revisar)} de {n_pl} revisadas{mal}"))
        paginas = [h.pagina for h in a.hallazgos if h.pagina]
        bien = sum(p.estado == "ok" for p in paginas)
        out.append(Fuente("Sitios web", "ok" if bien else "parcial", f"{bien} de {len(paginas)} respondieron"))
    else:
        out.append(Fuente("Sitios web", "omitida", "no se visitó ninguno; con --web se revisan, y también las plataformas gratuitas"))
    return out


def nombres_paises(paises: list[str]) -> str:
    dic = datos("senuelos.toml")["pais"]
    return ", ".join(dic[p]["nombre"] for p in paises) if paises else "toda la región"
