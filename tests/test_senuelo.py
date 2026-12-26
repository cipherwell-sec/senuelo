"""Pruebas sin red."""

import asyncio
import csv
import gzip
import io
import json
import os
import pickle
import subprocess
import sys
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path

import dns.message
import dns.rrset
import pytest
from rich.console import Console

from senuelo import analisis as recorrido
from senuelo import certificados, correo, crtsh, exportar, listas, plataformas, registro, web
from senuelo.analisis import Analisis, Fuente, Opciones
from senuelo.cli import main
from senuelo.dominio import DominioInvalido, a_ascii, a_unicode, datos, intermediario, leer_objetivo, limpio, plataforma, registrable, separar
from senuelo.registro import Consultor, Registro, leer_fecha, leer_rdap, leer_whois
from senuelo import resolucion
from senuelo.resolucion import Cifrado, Huella, Respuesta, Ritmo, leer_servidores, recorrer
from senuelo.riesgo import Hallazgo, agrupar, evaluar, marcar_lotes
from senuelo.salida import mostrar
from senuelo.variantes import Variante, clasificar, encaja, generar, ortografia, palabras, parecidas

HOY = date(2026, 12, 23)
CIRILICO = a_ascii("\u0435mpresa.com")  # la primera letra no es una e
ORIGINAL = Huella(True, ["a.dns.net", "b.dns.net"], ["8.8.4.4"], ["mx.empresa.com.mx"])


@pytest.fixture(autouse=True)
def sin_red(monkeypatch, tmp_path):
    """Ninguna prueba sale a internet ni toca tu copia local: si algo lo intenta, falla en vez de tardar."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    def no(*_, **__):
        raise ConnectionRefusedError("las pruebas no usan la red")

    monkeypatch.setattr(web.socket, "create_connection", no)
    monkeypatch.setattr(web.socket, "getaddrinfo", no)


def hallazgo(dominio="empresa-factura.com", tecnica="senuelo", dias=None, registrador="Otro", **dns):
    v = Variante(dominio, tecnica, "factura", "pagos", 3) if tecnica == "senuelo" else Variante(dominio, tecnica)
    reg = Registro("ok", HOY - timedelta(days=dias), registrador, "RDAP") if dias is not None else Registro("sin_servidor")
    return Hallazgo(v, Huella(True, **dns), reg)


def puntuar(h, reg=None):
    return evaluar(h, "empresa.com.mx", ORIGINAL, reg or Registro(), HOY)


# ------------------------------------------------------------ dominios
@pytest.mark.parametrize("entrada,esperado", [
    ("empresa.com.mx", "empresa.com.mx"), ("https://www.empresa.com.mx/a?b=c", "empresa.com.mx"),
    ("EMPRESA.MX", "empresa.mx"), ("http://u:p@portal.empresa.fin.ec:8443/x", "empresa.fin.ec"),
    ("peña.com", "xn--pea-8ma.com"),
])
def test_leer_objetivo(entrada, esperado):
    assert leer_objetivo(entrada) == esperado


@pytest.mark.parametrize("malo", ["", "empresa", "com.mx", "-a.com", "a b.com", "a..com", "x;rm -rf.com"])
def test_objetivo_invalido(malo):
    with pytest.raises(DominioInvalido):
        leer_objetivo(malo)


def test_limpio_quita_secuencias_de_terminal():
    assert "\x1b" not in limpio("\x1b[2J\x1b]0;x\x07hola\u202e") and limpio("a\n b") == "a b"


# ------------------------------------------------------------ variantes
def test_genera_senuelos_del_pais():
    g = generar("empresa.com.mx", ["mx"])
    for d in ("empresa-cfdi.com", "sat-empresa.com.mx", "facturaempresa.mx", "empresa.online", "empresacommx.com", "www-empresa.com"):
        assert d in g, d
    assert "empresa-dian.com" not in g and "empresa.com.mx" not in g


def test_sin_pais_usa_los_de_todos():
    g = generar("empresa.com", [])
    assert {"empresa-cfdi.com", "empresa-dian.com", "empresa-sunat.com"} <= set(g)


def test_perfiles_van_de_menos_a_mas():
    n = [len(generar("empresa.com.mx", ["mx"], p)) for p in ("rapido", "normal", "profundo")]
    assert n == sorted(n) and n[0] < n[1] < n[2]


def test_ortografia():
    assert "vodega" in ortografia("bodega") and "asulejo" in ortografia("azulejo")
    assert {"pena", "penia"} <= ortografia("peña") and "bodega" not in ortografia("bodega")


def test_variantes_son_dominios_validos():
    for d in generar("mi-empresa.com.mx", ["mx"]):
        assert d.isascii() and ".." not in d and not d.startswith("-") and len(d) < 254


def test_clasificar_encontrados():
    dic = palabras(["mx"])
    assert clasificar("empresa-portal-factura.xyz", "empresa.com.mx", dic).palabra == "factura"
    assert clasificar("empresarial.com", "empresa.com.mx", dic).tecnica == "certificado"
    assert clasificar("www.empresa.com.mx", "empresa.com.mx", dic) is None


@pytest.mark.parametrize("host,dominio,tecnica,palabra", [
    ("nuvia-login.vercel.app", "nuvia-login.vercel.app", "plataforma", "login"),
    ("www.minuvia.vercel.app", "minuvia.vercel.app", "plataforma", "mi"),
    ("x9.y.nuvia.com.co.verificar.xyz", "nuvia.com.co.verificar.xyz", "subdominio", ""),
    ("a.b.nuvia.enlinea-personas.co", "nuvia.enlinea-personas.co", "alojado", "personas"),
    ("nuvia-soporte24.top", "nuvia-soporte24.top", "senuelo", "soporte"),
])
def test_clasificar_donde_se_esconde_la_marca(host, dominio, tecnica, palabra):
    v = clasificar(host, "nuvia.com.co", palabras(["co"], "profundo"))
    assert (v.dominio, v.tecnica, v.palabra) == (dominio, tecnica, palabra)


@pytest.mark.parametrize("ajeno", ["larsonuviapment.com", "keenuviaty.net", "aldimart.pinuviallmart.shop"])
def test_letras_que_coinciden_no_son_la_marca(ajeno):
    assert clasificar(ajeno, "nuvia.com.co", palabras(["co"], "profundo")) is None


def test_encaja():
    assert all(encaja(e, "nuvia", {"login": 1}) for e in ("nuvia", "minuvia", "xnuvia", "nuvialogin", "a-nuvia-b", "24nuvialogin"))
    assert encaja("zzbancosombrazz", "bancosombra", {}) and not encaja("zznuviazz", "nuvia", {})


def test_certificado_vencido_solo_cuenta_en_dominios_propios():
    filas = [{"name_value": n, "not_before": "2026-08-01", "vencido": True} for n in ("empresa-pagos.live", "empresa.soporte-x.com", "empresa.vercel.app")]
    assert set(certificados.leer(filas, "empresa.com.mx").vistos) == {"empresa-pagos.live"}
    for f in filas:
        f["vencido"] = False
    assert len(certificados.leer(filas, "empresa.com.mx").vistos) == 3


def test_marca_mal_escrita_se_reconoce_en_nombres_ajenos():
    p = parecidas("bancosombra.com")
    assert p["vancosombra"] == "ortografia" and "bancosombra" not in p and parecidas("nuvia.com.co") == {}
    v = clasificar("www.vancosombra-login.xyz", "bancosombra.com", palabras(["co"]), "ortografia")
    assert (v.dominio, v.tecnica, v.palabra) == ("vancosombra-login.xyz", "ortografia", "login")
    assert clasificar("bancosombrs.top", "bancosombra.com", palabras(["co"]), "tecleo", "bancosombrs").palabra == ""  # «banco» es parte de la imitación


# ------------------------------------------------------------ plataformas
def test_plataforma_cuenta_como_terminacion():
    assert registrable("a.b.empresa.vercel.app") == "empresa.vercel.app" and plataforma("empresa.vercel.app") == "vercel.app"
    assert registrable("x.empresa.my.canva.site") == "empresa.my.canva.site"
    assert plataforma("empresa.com") == plataforma("vercel.app") == ""
    assert intermediario("empresa.com.mcas.ms") and not intermediario("mcas.ms.malo.com")


def test_plataformas_con_dns_se_prueban_sin_visitarlas():
    assert generar("empresa.com.mx", ["mx"])["empresa-login.pages.dev"].tecnica == "plataforma"
    assert not any(d.endswith(".vercel.app") for d in generar("empresa.com.mx", ["mx"]))


def test_plataforma_no_hereda_edad_ni_dueno():
    assert Consultor().uno("empresa-login.vercel.app").estado == "no_aplica"
    assert puntuar(hallazgo("empresa.vercel.app", "plataforma", a=["8.8.4.4"])).nivel != "propio"


def test_sondeo_distingue_publicado_de_libre(monkeypatch):
    def revisar(host, marca):
        if host == "empresa-login.vercel.app":
            return web.Pagina("ok", 200, "Empresa | Entrar", host, True, True)
        if host.endswith(".surge.sh"):
            return web.Pagina()  # caída
        return web.Pagina("ok", 200, "Reserva este nombre", host) if host.endswith(".webflow.io") else web.Pagina("ok", 404, "No existe", host)

    monkeypatch.setattr(plataformas.web, "revisar", revisar)
    hallados, sin_revisar = plataformas.sondear("empresa", palabras(["mx"]))
    assert list(hallados) == ["empresa-login.vercel.app"] and sin_revisar == ["surge.sh"]


# ------------------------------------------------------------ lista de phishing
def test_lista_busca_marca_e_imitaciones():
    lista = listas.Lista("ok", "", frozenset({"bancosombra-x.top", "login.vancosombra.xyz", "otro.com", "bancosombra_malo.com"}))
    assert listas.buscar(lista, "bancosombra", parecidas("bancosombra.com")) == {"bancosombra-x.top": "", "login.vancosombra.xyz": "vancosombra"}


def test_lista_comprimida_que_se_infla_se_rechaza():
    assert listas.leer(listas.descomprimir(gzip.compress(b"A.com\nb.net\nbasura\n"))) == {"a.com", "b.net"}
    with pytest.raises(ValueError):
        listas.descomprimir(gzip.compress(b"0" * 5_000_000), 1_000_000)
    with pytest.raises(ValueError):
        listas.descomprimir(gzip.compress(bytes(range(256)) * 99)[:-20])  # se cortó la descarga


@pytest.fixture
def cache(tmp_path):
    return tmp_path


def _falla(*_):
    raise TimeoutError


def test_lista_se_guarda_y_se_reusa(monkeypatch, cache):
    monkeypatch.setattr(listas, "_bajar", lambda _: gzip.compress("\n".join(f"d{i}.com" for i in range(1500)).encode()))
    assert listas.cargar().estado == "ok"
    monkeypatch.setattr(listas, "_bajar", _falla)
    assert listas.cargar().estado == "ok"  # aún vigente: ni lo intenta
    os.utime(cache / "senuelo" / "phishing.gz", (1.7e9, 1.7e9))
    vieja = listas.cargar()
    assert vieja.estado == "parcial" and len(vieja.dominios) == 1500 and "copia del" in vieja.detalle


@pytest.mark.parametrize("bajar", [lambda _: b"a.com\n", _falla])
def test_lista_que_falla_no_es_limpio(monkeypatch, cache, bajar):
    monkeypatch.setattr(listas, "_bajar", bajar)
    assert listas.cargar().estado == "caida" and listas.nuevos("empresa").estado == "caida"
    assert not list(cache.rglob("*.gz"))


def test_dominios_nuevos(monkeypatch, cache):
    relleno = "\n".join(f"d{i}.com" for i in range(100_001))
    disfrazado = "empres\u0430-pagos.com".encode("idna").decode()
    semanas = {"nrd7": f"# empresa: comentario\nmiempresa.top\n{disfrazado}\n", "nrd14-8": "miempresa.top\nxempresax.lat"}

    def bajar(url):
        nombre = url.rsplit("/", 1)[1].removesuffix(".txt")
        if nombre == "nrd28-22":
            raise TimeoutError
        return (relleno + "\n" + semanas.get(nombre, "")).encode()

    monkeypatch.setattr(listas, "_bajar", bajar)
    n = listas.nuevos("empresa")
    assert n.dominios == {"miempresa.top": 7, disfrazado: 7, "xempresax.lat": 14}
    assert n.estado == "parcial" and "faltan 1 de 4" in n.detalle
    v = clasificar(disfrazado, "empresa.com.mx", palabras(["mx"]))
    assert (v.tecnica, v.palabra) == ("visual", "pagos")
    assert listas.nuevos("sat").estado == "omitida"


# ------------------------------------------------------------ dominio real: SPF y DMARC
def real(spf=(), dmarc=(), **mas):
    zona = {"e.mx": {"TXT": list(spf)}, "_dmarc.e.mx": {"TXT": list(dmarc)}, **{k: {"TXT": v} for k, v in mas.pop("zona", {}).items()}}
    t = DNSFalso(zona)

    async def corre():
        return correo.evaluar("e.mx", await correo.leer_spf(t, "e.mx"), (await t.consulta("_dmarc.e.mx", "TXT")).valores)

    return asyncio.run(corre())


@pytest.mark.parametrize("spf,dmarc,veredicto", [
    ("v=spf1 mx -all", "", "abierto"),
    ("v=spf1 mx -all", "v=DMARC1; p=none; rua=mailto:a@e.mx", "abierto"),
    ("v=spf1 mx -all", "v=DMARC1; p=quarantine", "parcial"),
    ("v=spf1 mx ~all", "v=DMARC1;p=reject", "cerrado"),
    ("", "v=DMARC1; p=reject", "cerrado"),
    ("v=spf1 +all", "v=DMARC1; p=reject", "abierto"),      # cualquiera pasa el SPF
    ("v=spf1 all", "v=DMARC1; p=reject", "abierto"),       # sin signo es +
    ("v=spf1 mx -all", "v=DMARC1; p=reject; sp=none", "parcial"),
    ("v=spf1 mx -all", "v=DMARC1; p=reject; pct=20", "parcial"),
    ("v=spf1 mx -all", "v=DMARC1; p=reject; pct=0", "abierto"),
    ("v=spf1 mx -all", "v=DMARC1; p=reject; t=y", "parcial"),
    ("v=spf1 mx -all", "v=DMARC1; p=rechazar", "abierto"),  # política inválida
    ("v=spf1 mx -all", "v=DMARC12; p=reject", "abierto"),   # no es un DMARC
])
def test_correo_veredictos(spf, dmarc, veredicto):
    c = real([spf] if spf else [], [dmarc] if dmarc else [])
    assert c.veredicto == veredicto and c.razones and (c.pasos or veredicto == "cerrado")


def test_correo_registros_repetidos_no_valen():
    c = real(["v=spf1 -all", "v=spf1 mx -all"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert c.veredicto == "abierto" and any("más de un SPF" in r for r in c.razones)


def test_correo_nunca_sugiere_saltar_directo_a_bloquear():
    c = real(["v=spf1 mx ~all"], [])
    assert "p=none" in c.pasos[0] and "No saltes directo" in c.pasos[-1]
    assert "p=reject" in real(["v=spf1 -all"], []).pasos[0]  # salvo que no envíe correo


def test_correo_sin_respuesta_no_es_un_no():
    c = correo.evaluar("e.mx", correo.Spf(estado="error"), None)
    assert c.veredicto == "sin_saber" and not c.pasos


@pytest.mark.parametrize("rua, estado", [
    ("mailto:dmarc@e.mx", "ok"),
    ("mailto:dmarc@e.mx!10m", "ok"),
    ("mailto:tu-correo@e.mx", "plantilla"),
    ("mailto:Tu_Correo@e.mx", "plantilla"),
    ("mailto:dmarc@yourdomain.com", "plantilla"),
    ("mailto:<correo>@e.mx", "plantilla"),
    ("mailto:tu-correo@e.mx, mailto:abc@rua.servicio.com", "ok"),  # con uno que sirva basta
    ("dmarc@e.mx", "mal"),
    ("mailto:dmarc", "mal"),
    ("", "no_hay"),
])
def test_reportes_que_nadie_recibe(rua, estado):
    assert correo.reportes(rua, "e.mx")[0] == estado


def test_dominio_real_que_se_llama_como_un_ejemplo():
    assert correo.reportes("mailto:dmarc@tuempresa.mx", "tuempresa.mx")[0] == "ok"
    assert correo.reportes("mailto:dmarc@avisos.dominio.com", "dominio.com")[0] == "ok"


@pytest.mark.parametrize("politica", ["none", "quarantine", "reject"])
def test_correo_de_plantilla_se_corrige_antes_que_nada(politica):
    c = real(["v=spf1 mx -all"], [f"v=DMARC1; p={politica}; rua=mailto:tu-correo@e.mx"])
    assert any("tu-correo@e.mx" in r and "plantilla" in r for r in c.razones)
    assert "rua=mailto:dmarc@e.mx" in c.pasos[0] and "p=none" not in c.pasos[0]


def recibe(mx, dmarc="v=DMARC1; p=none; rua=mailto:a@e.mx"):
    return correo.evaluar("e.mx", correo.Spf("v=spf1 mx -all", "ok", "-"), [dmarc], mx)


def test_quien_recibe_el_correo():
    m365 = recibe(["e-mx.mail.protection.outlook.com"])
    assert (m365.filtros, m365.buzones) == ([], ["Microsoft 365"]) and "No se ve un filtro adicional" in m365.razones[-1]
    assert "Señuelo no reconoce" in recibe(["mail.e.mx"]).razones[-1]
    assert "no recibe correo" in recibe([]).razones[-1] and "No se pudo ver" in recibe(None).razones[-1]
    assert recibe(["mx.nohornetsecurity.com"]).filtros == []  # termina parecido, pero es otro dominio


def test_un_filtro_de_correo_no_sustituye_al_dmarc():
    c = recibe(["mx01.hornetsecurity.com", "mx02.hornetsecurity.com"])
    assert c.veredicto == "abierto" and c.filtros == ["Hornetsecurity"] and "Eso lo hace DMARC" in c.razones[-1]
    cerrado = recibe(["mx01.hornetsecurity.com"], "v=DMARC1; p=reject")
    assert cerrado.veredicto == "cerrado" and "DMARC" not in cerrado.razones[-1]
    assert "sin filtrarse" in recibe(["mx01.hornetsecurity.com", "e-mx.mail.protection.outlook.com"]).razones[-1]


def test_revisar_pregunta_el_mx(monkeypatch):
    t = DNSFalso({"e.mx": {"TXT": ["v=spf1 -all"], "MX": ["mx01.hornetsecurity.com"]}, "_dmarc.e.mx": {"TXT": ["v=DMARC1; p=none"]}})

    async def elegir(_):
        return t

    async def cerrar():
        pass

    t.cerrar = cerrar
    monkeypatch.setattr(correo, "elegir", elegir)
    assert correo.revisar("e.mx").filtros == ["Hornetsecurity"]


@pytest.mark.parametrize("mx, propio", [("mx01.hornetsecurity.com", False), ("mx1.privateemail.com", False), ("empresa-mx.mail.protection.outlook.com", True)])
def test_compartir_filtro_de_correo_no_prueba_mismo_dueno(mx, propio):
    h = evaluar(hallazgo(mx=[mx], ns=["ns.otro.net"]), "empresa.com.mx", Huella(True, ["ns1.empresa.com.mx"], ["9.9.9.9"], [mx]), Registro("ok"))
    assert (h.nivel == "propio") is propio


def test_spf_cuenta_consultas_anidadas_y_no_se_cicla():
    zona = {"a.net": ["v=spf1 include:b.net include:a.net ~all"], "b.net": ["v=spf1 a mx exists:%{i}.x.net ~all"]}
    c = real(["v=spf1 include:a.net -all"], ["v=DMARC1; p=reject"], zona=zona)
    assert any("más de 10 consultas" in r for r in c.razones)
    ok = asyncio.run(correo.leer_spf(DNSFalso({"e.mx": {"TXT": ["v=spf1 include:b.net redirect=z.net"]}, "b.net": {"TXT": zona["b.net"]}, "z.net": {"TXT": ["v=spf1 -all"]}}), "e.mx"))
    assert (ok.estado, ok.consultas, ok.final, ok.vacio) == ("ok", 5, "-", False)


def test_diccionario_sano():
    d = datos("senuelos.toml")
    for g in [*d["comun"].values(), *d["pais"].values()]:
        assert g["peso"] in (1, 2, 3) and len(set(g["palabras"])) == len(g["palabras"])
        assert not set(g["palabras"]) & set(g.get("lugar", []))
        assert all(w.isascii() and w.isalnum() and w == w.lower() for w in g["palabras"])


# ------------------------------------------------------------ registro
@pytest.mark.parametrize("t,f", [
    ("1998-09-18", date(1998, 9, 18)), ("2024-05-23T16:22:54Z", date(2024, 5, 23)), ("23.05.2024 16:22:54", date(2024, 5, 23)),
    ("05-Mar-2019", date(2019, 3, 5)), ("03/04/2026", None), ("2024-13-45", None), ("", None),
])
def test_fechas(t, f):
    assert leer_fecha(t) == f


def test_whois_mx_no_guarda_personas():
    r = leer_whois("Domain Name:       x.com.mx\nCreated On:        1998-09-18\nRegistrar:         CSC Corporate Domains, Inc\n\nRegistrant:\n   Name:           Juana Pérez\n")
    assert (r.estado, r.fecha, r.registrador) == ("ok", date(1998, 9, 18), "CSC Corporate Domains, Inc")
    assert "Juana" not in repr(r)


def test_whois_limite_y_ausencia_no_se_confunden():
    assert leer_whois("Query rate limit exceeded").estado == "error"
    assert leer_whois("No match for domain").estado == "no_encontrado"
    assert leer_whois("").estado == "error"


def test_rdap():
    r = leer_rdap({"events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
                   "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Reg\x1b[31m SA"]]]}]})
    assert r.fecha == date(2026, 12, 1) and "\x1b" not in r.registrador


# ------------------------------------------------------------ certificados
def test_certificados():
    c = certificados.leer([
        {"name_value": "*.empresa-pagos.top\nwww.empresa-pagos.top", "not_before": "2026-12-01T00:00:00"},
        {"name_value": "empresa-pagos.top", "not_before": "2026-11-01"},
        {"name_value": "www.empresa.com.mx.login-seguro.xyz", "not_before": "2026-12-02T00:00:00"},
        {"name_value": "empresa.com.mx.mcas.ms"},
        {"name_value": "mail.empresa.com.mx\nalguien@empresa.com", "common_name": None},
    ], "empresa.com.mx")
    assert c.vistos == {"empresa-pagos.top": date(2026, 11, 1), "www.empresa-pagos.top": date(2026, 12, 1), "www.empresa.com.mx.login-seguro.xyz": date(2026, 12, 2)}


@pytest.fixture
def crtsh_caido(monkeypatch):
    def falla(*_):
        raise TimeoutError

    monkeypatch.setattr(certificados.crtsh, "nombres", falla)
    monkeypatch.setattr(certificados, "bajar_json", falla)
    monkeypatch.setattr(certificados.time, "sleep", lambda _: None)


def test_certificados_caidos_no_es_limpio(crtsh_caido):
    assert certificados.buscar("empresa.com.mx").estado == "caido"
    assert certificados.buscar("sat.com.mx").estado == "omitido"


def test_certificados_vacio_tampoco_es_limpio(crtsh_caido, monkeypatch):
    monkeypatch.setattr(certificados.crtsh, "nombres", lambda *_: [])
    monkeypatch.setattr(certificados, "bajar_json", lambda *_: [])
    assert certificados.buscar("empresa.com.mx").estado == "caido"


def test_certificados_usa_la_web_si_falla_la_base(crtsh_caido, monkeypatch):
    monkeypatch.setattr(certificados, "bajar_json", lambda *_: [{"name_value": "empresa-x.top"}])
    c = certificados.buscar("empresa.com.mx")
    assert c.estado == "ok" and list(c.vistos) == ["empresa-x.top"]


def test_certificados_guarda_la_ultima_respuesta_buena(crtsh_caido, monkeypatch, cache):
    falla = certificados.crtsh.nombres
    monkeypatch.setattr(certificados.crtsh, "nombres", lambda *_: [{"name_value": "empresa-x.top", "not_before": "2026-12-01", "vencido": False}])
    certificados.buscar("empresa.com.mx")
    monkeypatch.setattr(certificados.crtsh, "nombres", falla)
    assert certificados.buscar("empresa.com.mx").estado == "ok"  # reciente: ni pregunta
    ruta = next(cache.rglob("empresa.json.gz"))
    ahora = certificados.time.time()
    os.utime(ruta, (ahora - 3 * 86400,) * 2)
    c = certificados.buscar("empresa.com.mx")
    assert c.estado == "copia" and "empresa-x.top" in c.vistos and "copia del" in c.detalle
    os.utime(ruta, (ahora - 60 * 86400,) * 2)
    assert certificados.buscar("empresa.com.mx").estado == "caido"
    ruta.write_bytes(b"\x1f\x8bdanado")
    assert certificados.buscar("empresa.com.mx").estado == "caido"


def _mensaje(tipo: bytes, cuerpo: bytes) -> bytes:
    return tipo + (len(cuerpo) + 4).to_bytes(4, "big") + cuerpo


def _leer(b: bytes):
    return crtsh.leer_filas(io.BytesIO(b).read, crtsh.time.monotonic() + 5)


def test_crtsh_lee_filas_y_errores():
    fila = (2).to_bytes(2, "big") + (3).to_bytes(4, "big") + b"a.b" + b"\xff\xff\xff\xff"
    assert _leer(_mensaje(b"T", b"xx") + _mensaje(b"D", fila) + _mensaje(b"C", b"SELECT 1\0") + _mensaje(b"Z", b"I")) == [["a.b", ""]]
    with pytest.raises(crtsh.CrtshError, match="muy ocupado"):
        _leer(_mensaje(b"E", b"SERROR\0Mmuy ocupado\0\0"))
    with pytest.raises(crtsh.CrtshError):
        _leer(b"D\xff\xff\xff\xff")


@pytest.mark.parametrize("mala", ["a'b", "a b", "a);--", "ñu", ""])
def test_crtsh_solo_acepta_marcas_limpias(mala):
    with pytest.raises(ValueError):
        crtsh.nombres(mala)


# ------------------------------------------------------------ riesgo
def test_senuelo_reciente_con_correo_es_critico():
    h = puntuar(hallazgo(dias=5, a=["9.9.9.9"], mx=["mx.malo.net"]))
    assert h.nivel == "critico" and h.puntaje == sum(p for p, _ in h.razones)


def test_viejo_baja_y_reciente_sube():
    assert puntuar(hallazgo(dias=3000, a=["9.9.9.9"])).puntaje < puntuar(hallazgo(a=["9.9.9.9"])).puntaje < puntuar(hallazgo(dias=3, a=["9.9.9.9"])).puntaje


@pytest.mark.parametrize("dns", [dict(ns=["ns1.empresa.com.mx"]), dict(a=["8.8.4.4"]), dict(mx=["mx.empresa.com.mx"])])
def test_registros_de_la_marca(dns):
    assert puntuar(hallazgo(**dns)).nivel == "propio"


def test_ip_compartida_de_cloudflare_no_cuenta_como_propio():
    assert puntuar(hallazgo(a=["8.8.4.4"], ns=["kay.ns.cloudflare.com", "rob.ns.cloudflare.com"])).nivel != "propio"


def test_mismo_registrador_comun_no_es_propio_pero_corporativo_si():
    assert puntuar(hallazgo(dias=9, registrador="GoDaddy"), Registro("ok", None, "GoDaddy")).nivel != "propio"
    assert puntuar(hallazgo(dias=9, registrador="MarkMonitor Inc."), Registro("ok", None, "MarkMonitor Inc.")).nivel == "propio"


def test_dns_de_hostinger_no_es_estacionamiento():
    con = lambda ns: puntuar(hallazgo(ns=[ns], a=["9.9.9.9"])).puntaje  # noqa: E731
    assert con("atlas.dns-parking.com") == con("ns1.cualquiera.net") > con("ns1.sedoparking.com")


def test_lotes():
    hs = [hallazgo(f"empresa{i}.com", "tecleo", 20, "Reg") for i in range(4)] + [hallazgo("otro.com", "tecleo", 21, "Reg")]
    marcar_lotes(hs)
    assert [h.lote for h in hs] == [4, 4, 4, 4, 1]
    assert [len(g) for g in agrupar([puntuar(h) for h in hs])] == [4, 1]
    assert any("lote" in t for _, t in puntuar(hs[0]).razones) and not any("lote" in t for _, t in puntuar(hs[4]).razones)


def test_reportado_sube_y_se_explica():
    h = hallazgo("empresa-factura.com", a=["9.9.9.9"])
    antes = puntuar(h).puntaje
    h.reportado = True
    assert puntuar(h).puntaje > antes and "Phishing.Database" in h.razones[0][1]


def test_dominio_viejo_que_hospeda_una_imitacion_no_baja_el_riesgo():
    h = puntuar(hallazgo("empresa.com.mx.taller-lopez.com", "subdominio", dias=4000, a=["9.9.9.9"]))
    assert h.nivel == "alto" and any("hackeado" in t for _, t in h.razones) and all(p >= 0 for p, _ in h.razones)


def test_reporte_viejo_que_ya_no_contesta_no_es_urgente():
    h = hallazgo("empresa.webcindario.com", "plataforma")
    h.reportado = True
    apagado = puntuar(h).puntaje
    h.dns.a = ["9.9.9.9"]
    assert apagado < 50 <= puntuar(h).puntaje


def test_paginas_en_el_mismo_hosting_no_son_un_lote_ni_reciben_correo():
    hs = [hallazgo(f"empresa{i}.gratis.net", "alojado", 90, "Reg", a=["9.9.9.9"], mx=["mx.gratis.net"]) for i in range(5)]
    marcar_lotes(hs)
    assert not any("lote" in t or "correo" in t for _, t in puntuar(hs[0]).razones)


def test_negocio_nuevo_con_nombre_parecido_no_es_alto():
    assert puntuar(hallazgo("deportesempresa.com", "certificado", dias=9, a=["9.9.9.9"], mx=["m.x"])).nivel == "medio"


def test_dominios_propios_declarados():
    h = hallazgo("empresa-pagos.com", dias=3, a=["9.9.9.9"], mx=["m.x"])
    assert evaluar(h, "empresa.com.mx", ORIGINAL, Registro(), HOY, ("empresa-pagos.com",)).nivel == "propio"


def test_pagina_retirada_o_dada_de_baja():
    h = hallazgo("empresa-login.vercel.app", "plataforma", a=["9.9.9.9"])
    base = puntuar(h).puntaje
    h.pagina = web.Pagina("ok", 403, "Suspected Phishing | Cloudflare")
    assert puntuar(h).puntaje > base
    h.pagina = web.Pagina("ok", 404, "No existe")
    assert puntuar(h).puntaje < base


# ------------------------------------------------------------ dns
class DNSFalso:
    """Zona en memoria. `pierde` = {(nombre, tipo): cuántas veces se pierde la respuesta}."""

    def __init__(self, zona, comodin=(), pierde=None):
        self.zona, self.comodin, self.pierde = zona, comodin, dict(pierde or {})

    async def consulta(self, d, tipo):
        if self.pierde.get((d, tipo), 0) > 0:
            self.pierde[d, tipo] -= 1
            return Respuesta("error")
        if d in self.zona:
            v = self.zona[d]
            return Respuesta("rota") if v == "rota" else Respuesta("ok" if v.get(tipo) else "vacio", v.get(tipo, []), True)
        if d.split(".", 1)[1] in self.comodin:
            return Respuesta("ok", ["1.2.3.4"]) if tipo == "A" else Respuesta("vacio")
        return Respuesta("nx")


REAL = {"NS": ["n.x"], "A": ["1.2.3.4"], "MX": ["m.x"]}


def test_tld_comodin_no_inventa_dominios():
    out = asyncio.run(recorrer(DNSFalso({"real.ws": REAL}, ("ws",)), ["real.ws", "nada.ws", "nada.com"]))
    assert {d for d, h in out.items() if h.existe} == {"real.ws"}


def test_comodin_visto_por_otra_fuente_si_cuenta():
    n = "empresa.com.mx.malo.top"
    out = asyncio.run(recorrer(DNSFalso({}, ("com.mx.malo.top",)), [n], vistos=True))
    assert out[n].existe and out[n].comodin
    assert not asyncio.run(recorrer(DNSFalso({}, ("com.mx.malo.top",)), [n]))[n].existe


def test_pais_que_contesta_a_todo_no_revive_dominios_muertos():
    out = asyncio.run(recorrer(DNSFalso({}, ("com.ph",)), ["empresa-pagos.com.ph"], vistos=True))
    assert not out["empresa-pagos.com.ph"].existe


@pytest.mark.parametrize("ip, quedan", [("0.0.0.0", []), ("127.0.0.1", []), ("10.1.2.3", []), ("9.9.9.9", ["9.9.9.9"])])
def test_direccion_que_no_lleva_a_nadie_no_es_servidor(ip, quedan):
    m = dns.message.make_response(dns.message.make_query("empresa.myftp.org", "A"))
    m.answer.append(dns.rrset.from_text("empresa.myftp.org.", 60, "IN", "A", ip))
    assert resolucion._leer(m, "empresa.myftp.org", "A").valores == quedan


def test_comodin_que_rota_la_ip():
    class Rota(DNSFalso):
        async def consulta(self, d, tipo):
            self.n = getattr(self, "n", 0) + 1
            return Respuesta("ok", [f"64.29.17.{self.n}"]) if tipo == "A" else Respuesta("vacio")

    out = asyncio.run(recorrer(Rota({}), ["empresa.vercel.app"], vistos=True))
    assert out["empresa.vercel.app"].comodin


def test_respuesta_perdida_se_repite():
    h = asyncio.run(recorrer(DNSFalso({"x.com": REAL}, pierde={("x.com", "MX"): 1, ("x.com", "A"): 1}), ["x.com"]))["x.com"]
    assert (h.a, h.mx, h.sin_saber) == (["1.2.3.4"], ["m.x"], ())


def test_respuesta_perdida_no_es_un_no_tiene():
    d = "empresa-factura.com"
    h = asyncio.run(recorrer(DNSFalso({d: REAL}, pierde={(d, "MX"): 9}), [d]))[d]
    assert h.existe and h.sin_saber == ("correo",)
    textos = [t for _, t in puntuar(Hallazgo(Variante(d, "senuelo", "factura", "pagos", 3), h)).razones]
    assert any("No se pudo comprobar: correo" in t for t in textos)


def test_sin_ninguna_respuesta_queda_en_duda():
    todo = {("x.com", t): 9 for t in ("NS", "A", "MX")}
    assert asyncio.run(recorrer(DNSFalso({"x.com": REAL}, pierde=todo), ["x.com"]))["x.com"].existe is None


def test_delegacion_rota_cuenta_como_registrado():
    h = asyncio.run(recorrer(DNSFalso({"x.com": "rota"}), ["x.com"]))["x.com"]
    assert h.existe and h.rota


def test_servidores():
    assert leer_servidores(None) is None and leer_servidores("sistema") == ["sistema"]
    assert leer_servidores("1.1.1.1, 8.8.8.8") == ["1.1.1.1", "8.8.8.8"]
    with pytest.raises(ValueError):
        leer_servidores("hola")


def test_servidor_saturado_se_deja_de_usar():
    pedidos = {"1.1.1.1": 0, "8.8.8.8": 0}

    async def corre():
        t = Cifrado(list(pedidos))
        for c in t.conexiones:
            async def pedir(nombre, tipo, espera, c=c):
                pedidos[c.ip] += 1
                if c.suelta or c.ip == "8.8.8.8":
                    raise TimeoutError
                m = dns.message.make_query(nombre, tipo)
                return dns.message.make_response(m)

            c.pedir = pedir
        out = [await t.consulta(f"d{i}.com", "A") for i in range(40)]
        return out, t.nombre

    out, nombre = asyncio.run(corre())
    assert {r.estado for r in out} == {"vacio"} and nombre == "DNS cifrado (1.1.1.1)"
    # Contestar entre medio no lo salva: las pérdidas seguidas son por servidor.
    assert pedidos["8.8.8.8"] == Cifrado.PACIENCIA and pedidos["1.1.1.1"] == 40


def test_ritmo_sube_despacio_y_baja_una_vez_por_segundo():
    r = Ritmo(16)
    for _ in range(100):
        r.anotar(False, 0)
    alto = r.limite
    assert 16 < alto < 30
    for _ in range(9):
        r.anotar(True, 5.0)
    assert r.limite == alto * 0.75
    for i in range(50):
        r.anotar(True, 10.0 + 2 * i)
    assert r.limite == Ritmo.PISO


# ------------------------------------------------------------ web
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.8", "169.254.169.254", "192.168.1.1", "::1"])
def test_web_no_toca_red_interna(monkeypatch, ip):
    monkeypatch.setattr(web.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("8.8.8.8", 443)), (0, 0, 0, "", (ip, 443))])
    monkeypatch.setattr(web.socket, "create_connection", lambda *a, **k: pytest.fail("se conectó"))
    assert web.revisar("malo.com", "empresa").estado == "bloqueada"


# ------------------------------------------------------------ salidas
@pytest.fixture
def analisis():
    h = hallazgo(dias=5, a=["9.9.9.9"], mx=["mx.malo.net"], registrador="=HYPERLINK(\"x\")<script>alert(1)</script>")
    h.pagina = web.Pagina("ok", 200, "<img src=x onerror=alert(1)>", "empresa-factura.com", True, True)
    a = Analisis("empresa.com.mx", Opciones(["mx"]), datetime(2026, 12, 23).astimezone(), 10, ORIGINAL)
    a.hallazgos, a.fuentes = [puntuar(h)], [Fuente("DNS", "ok", "10")]
    return a


def test_html_escapa_y_neutraliza(analisis):
    s = exportar.a_html(analisis)
    assert "<script>" not in s and "<img src=x" not in s
    assert "empresa-factura[.]com" in s and "empresa-factura.com" not in s


def test_csv_sin_formulas(analisis):
    assert "'=HYPERLINK" in exportar.a_csv(analisis)


def test_json_valido(analisis):
    assert json.loads(exportar.a_json(analisis))["hallazgos"][0]["nivel"] == "critico"


def test_un_lote_grande_no_tapa_la_tabla(analisis):
    hs = [puntuar(hallazgo(f"empresa{i:02}.com", "tecleo", 20, "Reg")) for i in range(40)]
    marcar_lotes(hs)
    analisis.hallazgos = [puntuar(h) for h in hs] + analisis.hallazgos

    def texto(**k):
        c = Console(width=100, file=io.StringIO())
        mostrar(c, analisis, **k)
        return c.file.getvalue()

    corto = texto()
    assert "y 37 más del mismo lote" in corto and "empresa-factura.com" in corto and "sin mostrar" not in corto
    assert all(f"empresa{i:02}.com" in texto(todo=True) for i in range(40))


def test_el_dominio_real_sale_en_todas_las_salidas(analisis):
    analisis.correo = correo.evaluar("empresa.com.mx", correo.Spf("v=spf1 mx <b>", "ok", "~"), [])
    c = Console(width=100, file=io.StringIO())
    mostrar(c, analisis)
    assert "dominio real" in c.file.getvalue().lower() and "p=quarantine" in c.file.getvalue()
    assert json.loads(exportar.a_json(analisis))["correo_propio"]["veredicto"] == "abierto"
    assert "p=quarantine" in exportar.a_html(analisis) and "<b>" not in exportar.a_html(analisis).split("<main")[1].split("conteo")[0].replace("<b>3", "")


# ------------------------------------------------------------ recorrido completo, con fuentes simuladas
def test_recorrido_junta_todas_las_fuentes(monkeypatch):
    real_ = {"empresa.com.mx": ["1.1.1.9"], "empresa-factura.com": ["2.2.2.2"], "empresa-cosarara.top": ["3.3.3.3"], "cobrosempresa.lat": [], "empresa-login.vercel.app": ["4.4.4.4"]}

    def resolver(nombres, dns=None, avance=None, vistos=False):
        return {n: Huella(True, ["ns.x.net"], real_[n]) if n in real_ else Huella(False) for n in nombres}, "DNS falso"

    monkeypatch.setattr(recorrido, "resolver", resolver)
    monkeypatch.setattr(recorrido.correo, "revisar", lambda *_: correo.evaluar("empresa.com.mx", correo.Spf(), []))
    monkeypatch.setattr(recorrido.certificados, "buscar", lambda o: certificados.leer([{"name_value": "www.empresa-cosarara.top", "not_before": "2026-12-01"}], o))
    monkeypatch.setattr(recorrido.listas, "cargar", lambda: listas.Lista("ok", "", frozenset({"empresa-factura.com", "empresa-login.vercel.app", "empresa-borrado.xyz"})))
    monkeypatch.setattr(recorrido.listas, "nuevos", lambda *_: listas.Nuevos("ok", "", {"cobrosempresa.lat": 7}, 9))
    monkeypatch.setattr(recorrido, "Consultor", type("C", (), {"preparar": lambda *_: None, "todos": lambda _, d, p=None: {x: Registro("sin_fecha") for x in d}}))
    a = recorrido.analizar("empresa.com.mx", Opciones(["mx"], "rapido"))
    por = {h.dominio: h for h in a.hallazgos}
    assert por["cobrosempresa.lat"].nuevo == 7 and any("menos de 7 días" in t for _, t in por["cobrosempresa.lat"].razones)
    assert set(por) == {"cobrosempresa.lat", "empresa-factura.com", "empresa-cosarara.top", "empresa-login.vercel.app"}
    assert por["empresa-factura.com"].reportado and por["empresa-login.vercel.app"].variante.tecnica == "plataforma"
    assert not por["empresa-cosarara.top"].reportado and por["empresa-cosarara.top"].en_certificados
    f = {x.nombre: x for x in a.fuentes}
    assert "3 coincidencias" in f["Phishing reportado"].detalle and "1 que vieron otras fuentes ya no existen" in f["DNS"].detalle


@pytest.mark.parametrize("estados, espera", [
    (["ok", "sin_servidor"], "ok"), (["no_encontrado"], "ok"), (["sin_fecha"], "ok"), (["ok", "error"], "parcial"),
    (["no_encontrado", "error"], "parcial"), (["error"], "caida"), (["error", "sin_servidor"], "caida"), (["sin_servidor"], "omitida")])
def test_el_registro_solo_falla_si_nadie_contesta(estados, espera):
    assert recorrido._fuente_registro(Counter(estados), 0).estado == espera


_SIN_WHOIS = "domain: MX\nstatus: ACTIVE\n"


@pytest.mark.parametrize("catalogo, respuesta, espera", [(True, None, "error"), (True, "", "error"), (False, _SIN_WHOIS, "error"), (True, _SIN_WHOIS, "sin_servidor")])
def test_sin_respuesta_no_es_un_pais_sin_consulta(monkeypatch, catalogo, respuesta, espera):
    def bajar(*_):
        if not catalogo:
            raise OSError
        return {"services": [[["com"], ["https://rdap.example/"]]]}

    monkeypatch.setattr(registro, "bajar_json", bajar)
    c = Consultor()
    monkeypatch.setattr(c, "_whois_crudo", lambda *_: respuesta)
    c.preparar(["empresa.com.mx"])
    assert c.uno("empresa.com.mx").estado == espera


# ------------------------------------------------------------ cli
def test_solo_lista_deja_limpia_la_salida(capsys):
    assert main(["empresa.com.mx", "--solo-lista", "--perfil", "rapido"]) == 0
    lineas = capsys.readouterr().out.splitlines()
    assert "empresa-factura.com" in lineas and all(a_unicode(x) and " " not in x for x in lineas)


def correr(analisis, tmp_path, *args):
    """El comando en otro proceso, con el análisis ya hecho y la codificación que usa Windows al redirigir la salida."""
    analisis.hallazgos.append(puntuar(hallazgo(CIRILICO, "visual", 6, "Otro", a=["9.9.9.9"])))
    (tmp_path / "a.pickle").write_bytes(pickle.dumps(analisis))
    codigo = ("import pickle, sys; from pathlib import Path; from senuelo import cli; "
              "cli.analizar = lambda *_: pickle.loads(Path(sys.argv[1]).read_bytes()); sys.exit(cli.main(sys.argv[2:]))")
    entorno = {**os.environ, "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp1252", "PYTHONPATH": str(Path(exportar.__file__).parents[1])}
    r = subprocess.run([sys.executable, "-c", codigo, str(tmp_path / "a.pickle"), "empresa.com.mx", *args], capture_output=True, env=entorno, timeout=60)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    return r.stdout.decode("utf-8")


def test_el_informe_se_puede_mandar_a_un_archivo(analisis, tmp_path):
    salida = correr(analisis, tmp_path, "--todo")
    assert "⣀" in salida and "▍" in salida and "empresa-factura.com" in salida


def test_el_json_llega_entero_a_otro_programa(analisis, tmp_path):
    legibles = [h["legible"] for h in json.loads(correr(analisis, tmp_path, "--json", "-"))["hallazgos"]]
    assert a_unicode(CIRILICO) in legibles


def test_en_windows_el_json_para_otro_programa_es_ascii(analisis):
    analisis.hallazgos.append(puntuar(hallazgo(CIRILICO, "visual", 6)))
    s = exportar.a_json(analisis, ascii=True)
    assert s.isascii() and json.loads(s) == json.loads(exportar.a_json(analisis))


def test_el_csv_abre_bien_en_excel(analisis, tmp_path):
    ruta = tmp_path / "x.csv"
    correr(analisis, tmp_path, "--csv", str(ruta))
    b = ruta.read_bytes()
    filas = list(csv.reader(io.StringIO(b.decode("utf-8-sig"), newline="")))
    assert b.startswith(b"\xef\xbb\xbf") and len(filas) == 3 and all(filas)  # en Windows salía una fila vacía entre cada dos


@pytest.mark.parametrize("args", [["empresa"], ["empresa.com", "--pais", "zz"], ["empresa.com", "--html", "/no/existe/x.html"], ["empresa.com", "--palabras", "/no/existe"], ["empresa.com", "--dns", "hola"]])
def test_errores_de_uso(args, capsys):
    with pytest.raises(SystemExit) as e:
        main(args)
    assert e.value.code == 2


def test_separar():
    assert separar("a.b.com.co") == ("b", "com.co") and separar("x.info") == ("x", "info")
