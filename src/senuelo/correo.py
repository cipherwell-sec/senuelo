"""¿Alguien puede enviar correos con tu dominio REAL?

Los dominios parecidos son la mitad del problema. La otra mitad es que el
atacante ponga tu dirección verdadera en el remitente. Eso lo frenan dos
registros DNS públicos, SPF y DMARC, y aquí se leen y se explican.

Solo son consultas DNS: no se envía ningún correo.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

from .dominio import datos, limpio
from .resolucion import DNSCaido, elegir

ABIERTO, PARCIAL, CERRADO, SIN_SABER = "abierto", "parcial", "cerrado", "sin_saber"
_MAX_SPF = 10  # más consultas que esto y el SPF deja de valer (RFC 7208)


@dataclass
class Spf:
    texto: str = ""
    estado: str = "no_hay"  # ok · no_hay · varios · excede · error
    final: str = ""         # el «all» que decide: +, ?, ~ o -
    consultas: int = 0
    vacio: bool = False     # «v=spf1 -all»: este dominio dice que no envía correo


@dataclass
class Correo:
    veredicto: str = SIN_SABER
    titular: str = ""
    razones: list[str] = field(default_factory=list)
    pasos: list[str] = field(default_factory=list)
    spf: str = ""
    dmarc: str = ""
    mx: list[str] | None = None  # None: no se pudo preguntar
    filtros: list[str] = field(default_factory=list)  # Hornetsecurity, Proofpoint…
    buzones: list[str] = field(default_factory=list)  # Microsoft 365, Google…


def _termina(host: str, sufijos: list[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in sufijos)


def proveedores(mx: list[str], tipo: str) -> list[str]:
    """`tipo`: filtros o buzones. ['aspmx.l.google.com'] -> ['Google Workspace']."""
    return [nombre for nombre, sufijos in datos("correo.toml")[tipo].items() if any(_termina(h, sufijos) for h in mx)]


def mx_compartido(host: str) -> bool:
    """¿Muchos clientes ajenos entre sí usan este mismo servidor? Entonces no prueba que sean el mismo dueño."""
    d = datos("correo.toml")
    conocido = any(_termina(host, s) for tipo in ("filtros", "buzones") for s in d[tipo].values())
    return conocido and not _termina(host, d["identifica"]["sufijos"])


# Lo que traen los ejemplos de internet y a veces nadie cambia: «tu-correo@», «@yourdomain.com».
_BUZON_DE_EJEMPLO = {"tucorreo", "tuemail", "tumail", "sucorreo", "suemail", "micorreo", "miemail", "tunombre", "nombre", "usuario", "ejemplo",
                     "youremail", "yourmail", "youraddress", "yourname", "emailaddress", "username", "user", "example"}
_DOMINIO_DE_EJEMPLO = {"tudominio", "sudominio", "midominio", "dominio", "tuempresa", "suempresa", "ejemplo",
                       "yourdomain", "yourcompany", "mydomain", "domain", "example"}


def reportes(rua: str, dominio: str) -> tuple[str, str]:
    """A dónde llegan los reportes de DMARC: (no_hay · ok · plantilla · mal, dirección)."""
    peor = ("no_hay", "")
    for x in filter(None, (x.strip() for x in rua.split(","))):
        m = re.fullmatch(r"mailto:([^@!\s]+)@([^@!\s]+)(?:!\d+[kmgt]?)?", x, re.I)
        if not m:
            if re.match(r"(?!mailto:)[a-z][a-z0-9+.-]*:", x, re.I):
                return "ok", x  # otro medio que no sabemos juzgar
            peor = ("mal", x)
            continue
        buzon, dom = re.sub(r"[-_.]", "", m[1].lower()), m[2].lower().rstrip(".")
        ajeno = dom != dominio and not dom.endswith("." + dominio)
        if buzon in _BUZON_DE_EJEMPLO or re.search(r"[<>\[\]{}]", x) or ajeno and re.sub("-", "", dom.split(".")[0]) in _DOMINIO_DE_EJEMPLO:
            peor = ("plantilla", f"{m[1]}@{m[2]}")
            continue
        return "ok", f"{m[1]}@{m[2]}"
    return peor


def etiquetas(registro: str) -> dict[str, str]:
    """'v=DMARC1; p=none' -> {'v': 'DMARC1', 'p': 'none'}."""
    out: dict[str, str] = {}
    for parte in registro.split(";"):
        k, sep, v = parte.partition("=")
        if sep:
            out.setdefault(k.strip().lower(), v.strip())
    return out


async def leer_spf(t, dominio: str, cuenta: list[int] | None = None, nivel: int = 0) -> Spf:
    r = await t.consulta(dominio, "TXT")
    if r.estado in ("error", "rota"):
        return Spf(estado="error")
    regs = [x for x in r.valores if re.match(r"v=spf1(\s|$)", x, re.I)]
    if len(regs) != 1:
        return Spf(estado="varios" if regs else "no_hay")
    s, cuenta = Spf(regs[0], "ok"), cuenta if cuenta is not None else [0]
    redirige, mecanismos = "", 0
    for termino in regs[0].split()[1:]:
        signo = termino[0] if termino[0] in "+-~?" else "+"
        cuerpo = termino.lstrip("+-~?")
        nombre = re.split(r"[:=/]", cuerpo, maxsplit=1)[0].lower()
        destino = re.split(r"[:=]", cuerpo, maxsplit=1)[-1].lower().rstrip(".")
        if nombre == "all":
            s.final = signo
            break  # lo que va después de «all» no cuenta
        mecanismos += nombre not in ("redirect", "exp")
        if nombre in ("include", "a", "mx", "ptr", "exists"):
            cuenta[0] += 1
        if nombre == "redirect":
            redirige = destino
        if nombre == "include" and "%" not in destino and nivel < 6 and cuenta[0] <= _MAX_SPF:
            dentro = await leer_spf(t, destino, cuenta, nivel + 1)
            if dentro.estado == "error":
                s.estado = "error"
    if redirige and not s.final:
        cuenta[0] += 1
        if nivel < 6 and cuenta[0] <= _MAX_SPF:
            otro = await leer_spf(t, redirige, cuenta, nivel + 1)
            s.final, mecanismos = otro.final, mecanismos + 1
            if otro.estado != "ok":
                s.estado = "error"
    s.consultas, s.vacio = cuenta[0], s.final == "-" and not mecanismos
    if cuenta[0] > _MAX_SPF:
        s.estado = "excede"
    return s


def _quien_recibe(c: Correo) -> str:
    if c.mx is None:
        return "No se pudo ver qué servidor recibe el correo"
    if not c.mx:
        return "No tiene MX: este dominio no recibe correo"
    if c.filtros:
        texto = f"El correo entra por {' y '.join(c.filtros)}, un filtro de seguridad"
        if c.buzones:
            texto += f". Pero también hay un MX directo a {' y '.join(c.buzones)}: por ahí entra sin filtrarse"
        if c.veredicto != CERRADO:
            texto += ". El filtro cuida lo que llega a tus buzones; no evita que le escriban a tus clientes con tu nombre. Eso lo hace DMARC"
        return texto
    if c.buzones:
        return f"El correo lo recibe {' y '.join(c.buzones)}. No se ve un filtro adicional; los que se conectan por API no aparecen en el DNS"
    return f"El correo lo recibe {c.mx[0]}, un proveedor que Señuelo no reconoce: puede ser un servidor propio o un filtro"


def evaluar(dominio: str, spf: Spf, dmarc: list[str] | None, mx: list[str] | None = None) -> Correo:
    """`dmarc` son los TXT de _dmarc.dominio. En `dmarc` y `mx`, None es que no se pudo preguntar."""
    c = Correo(spf=limpio(spf.texto, 300), mx=None if mx is None else [limpio(h) for h in mx])
    c.filtros, c.buzones = proveedores(mx or [], "filtros"), proveedores(mx or [], "buzones")
    regs = [x for x in dmarc or [] if re.match(r"v\s*=\s*DMARC1\s*(;|$)", x, re.I)]
    c.dmarc = limpio(regs[0], 300) if regs else ""
    if dmarc is None:
        c.titular = "No se pudo comprobar: el DNS no contestó. Repite el análisis"
        c.razones.append(_quien_recibe(c))
        return c

    # --- qué pide el DMARC que hagan con un correo falso
    e = etiquetas(regs[0]) if len(regs) == 1 else {}
    politica = e.get("p", "none").lower() if e else ""
    if politica not in ("", "none", "quarantine", "reject"):
        politica = "none"
    estado_rua, destino = reportes(e.get("rua", ""), dominio)
    fuerza = {"": 0, "none": 0, "quarantine": 1, "reject": 2}[politica]
    if not regs:
        c.razones.append("No hay DMARC: nadie sabe qué hacer con un correo falso a tu nombre")
    elif len(regs) > 1:
        c.razones.append(f"Hay {len(regs)} registros DMARC y solo se permite uno: se ignoran todos")
    else:
        c.razones.append({
            "none": "DMARC con p=none: solo observa, no bloquea nada",
            "quarantine": "DMARC con p=quarantine: los correos falsos van a no deseados",
            "reject": "DMARC con p=reject: pide rechazar los correos falsos",
        }[politica])
        if fuerza and e.get("t", "").lower() == "y":
            fuerza -= 1
            c.razones.append("Está en modo de prueba (t=y): se aplica un nivel menos de lo que dice")
        pct = e.get("pct", "100")
        if fuerza and pct.isdigit() and int(pct) < 100:
            fuerza = min(fuerza, 1 if int(pct) else 0)
            c.razones.append(f"Dice pct={int(pct)}: muchos servidores lo aplican solo a esa parte de los correos")
        sub = e.get("sp", politica).lower()
        if fuerza and {"none": 0, "quarantine": 1}.get(sub, 2) < fuerza:
            fuerza = min(fuerza, 1)
            c.razones.append(f"Los subdominios quedan más abiertos (sp={limpio(sub, 12)}): sirve algo como avisos.{dominio}")
        if politica == "none" and estado_rua == "no_hay":
            c.razones.append("Tampoco pide reportes (rua), así que ni siquiera está observando")
        elif estado_rua == "plantilla":
            c.razones.append(f"Los reportes van a {limpio(destino, 80)}, que parece texto de plantilla: es probable que nadie los reciba")
        elif estado_rua == "mal":
            c.razones.append(f"El correo de reportes está mal escrito ({limpio(destino, 80)}) y no llegan: debe ser mailto: y una dirección completa")

    # --- quién puede enviar, según el SPF
    if spf.estado == "ok" and spf.final == "+":
        fuerza = 0
        c.razones.append("El SPF termina en +all: autoriza a cualquier servidor del mundo, y eso anula al DMARC")
    elif spf.estado == "no_hay":
        c.razones.append("No hay SPF: no se sabe qué servidores envían por ti")
    elif spf.estado == "varios":
        c.razones.append("Hay más de un SPF y solo se permite uno: ninguno vale")
    elif spf.estado == "excede":
        c.razones.append(f"El SPF necesita más de {_MAX_SPF} consultas: muchos servidores lo dan por inválido, incluso en tus correos legítimos")
    elif spf.estado == "error":
        c.razones.append("El SPF no se pudo leer completo")
    elif spf.final in ("", "?"):
        c.razones.append("El SPF no dice qué hacer con los demás servidores: le falta terminar en ~all o -all")
    elif spf.vacio:
        c.razones.append("El SPF dice que este dominio no envía correo")

    c.veredicto = (ABIERTO, PARCIAL, CERRADO)[fuerza]
    c.titular = {
        ABIERTO: "Sí. Nada protege el remitente que ve quien recibe el correo",
        PARCIAL: "En parte. Hay protección, pero incompleta",
        CERRADO: "Difícilmente. El dominio pide rechazar los correos falsos",
    }[c.veredicto]
    c.razones.append(_quien_recibe(c))
    c.pasos = _pasos(dominio, c, spf, regs, estado_rua, politica)
    return c


def _pasos(dominio: str, c: Correo, spf: Spf, regs: list[str], estado_rua: str, politica: str) -> list[str]:
    pasos = []
    if spf.final == "+":
        pasos.append("Cambia +all por ~all en el SPF. Es lo más urgente")
    if len(regs) > 1:
        pasos.append("Deja un solo registro DMARC")
    arreglo = [f"En _dmarc.{dominio}, cambia el correo de reportes por uno que exista y que alguien lea: rua=mailto:dmarc@{dominio}"]
    arreglo = arreglo if estado_rua in ("plantilla", "mal") else []
    if c.veredicto == CERRADO:
        return pasos + arreglo
    if spf.vacio:
        return [*pasos, f"Como no envía correo, puedes cerrarlo de una vez. En _dmarc.{dominio}: v=DMARC1; p=reject"]
    pasos += arreglo
    if not regs or (politica == "none" and estado_rua == "no_hay"):
        pasos.append(f"Publica en _dmarc.{dominio}: v=DMARC1; p=none; rua=mailto:dmarc@{dominio} (observa y te manda reportes)")
    if politica in ("", "none"):
        pasos.append("Con los reportes de unas semanas, ubica todo lo que envía por ti: facturación, CRM, boletines. Corrige lo que falle")
        pasos.append("Sube a p=quarantine y después a p=reject. No saltes directo: puedes bloquear tus propios correos")
    elif politica == "quarantine":
        pasos.append("Si los reportes ya salen limpios, sube a p=reject")
    elif spf.final != "+":
        pasos.append("Quita del DMARC lo que lo debilita (t=y, pct o sp) cuando los reportes salgan limpios")
    return pasos


async def _revisar(dominio: str, servidores: list[str] | None) -> Correo:
    t = await elegir(servidores)
    try:
        spf, d, mx = await asyncio.gather(leer_spf(t, dominio), t.consulta(f"_dmarc.{dominio}", "TXT"), t.consulta(dominio, "MX"))
        return evaluar(dominio, spf, *(None if r.estado in ("error", "rota") else r.valores for r in (d, mx)))
    finally:
        await t.cerrar()


def revisar(dominio: str, servidores: list[str] | None = None) -> Correo:
    try:
        return asyncio.run(_revisar(dominio, servidores))
    except DNSCaido:
        return evaluar(dominio, Spf(estado="error"), None)
