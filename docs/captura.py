"""Genera docs/captura.svg con una empresa ficticia, para no exhibir a nadie real."""

from datetime import date, datetime, timedelta

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

from senuelo.analisis import Analisis, Fuente, Opciones
from senuelo.correo import Spf
from senuelo.correo import evaluar as evaluar_correo
from senuelo.dominio import a_ascii
from senuelo.marca import CIPHER, SLATE, banner
from senuelo.registro import Registro
from senuelo.resolucion import Huella
from senuelo.riesgo import ORDEN_NIVEL, Hallazgo, evaluar, marcar_lotes
from senuelo.salida import mostrar, rotulo
from senuelo.variantes import Variante

OBJETIVO = "miempresa.example"
original, registro = Huella(True, ["ns1.miempresa.example"], ["192.0.2.10"], ["mx.miempresa.example"]), Registro("ok", date(2009, 4, 2), "Registrador A")
casos = [
    (Variante("miempresa-cfdi.example", "senuelo", "cfdi", "pais.mx", 3), 6, True, True, "Registrador B"),
    (Variante("facturamiempresa.example", "senuelo", "factura", "pagos", 3), 48, True, True, "Registrador C"),
    (Variante(a_ascii("miempres\u0430.example"), "visual"), 200, True, True, "Registrador B"),
    *((Variante(f"{x}.example", "tecleo"), 12, False, False, "Registrador D") for x in ("miempreas", "miempesa", "mimepresa")),
    (Variante("soporte-miempresa.example", "senuelo", "soporte", "soporte", 2), 420, True, False, "Registrador B"),
    (Variante("miempreza.example", "ortografia"), 900, True, True, "Registrador C"),
]
hs = [Hallazgo(v, Huella(True, ["ns.otro.example"], ["198.51.100.7"] * web, ["mx.otro.example"] * mx),
               Registro("ok", date.today() - timedelta(days=d), r, "RDAP")) for v, d, web, mx, r in casos]
hs.append(Hallazgo(Variante("miempresa-pagos.example", "senuelo", "pagos", "pagos", 3), Huella(True, ["ns1.miempresa.example"], ["192.0.2.11"])))
hs[1].nuevo, hs[1].registro = 7, Registro("sin_servidor")
hs[6].reportado = True
marcar_lotes(hs)
for h in hs:
    evaluar(h, OBJETIVO, original, registro)
a = Analisis(OBJETIVO, Opciones(["mx"]), datetime.now().astimezone(), 3015, original, registro, hallazgos=sorted(hs, key=lambda h: (ORDEN_NIVEL.index(h.nivel), -h.puntaje)))
a.correo = evaluar_correo(OBJETIVO, Spf("v=spf1 include:correo.example ~all", "ok", "~"), ["v=DMARC1; p=none"], ["miempresa-example.mail.protection.outlook.com"])
a.fuentes = [Fuente("DNS", "ok", "3,015 dominios por DNS cifrado (1.1.1.1, 8.8.8.8)"), Fuente("RDAP y WHOIS", "ok", "9 con fecha de alta"),
             Fuente("Certificados", "parcial", "31 nombres con la marca. crt.sh respondió 502; se usó la copia del 24/12/2026"),
             Fuente("Dominios nuevos", "ok", "2 con la marca entre 13,963,724 registrados en las últimas semanas"),
             Fuente("Phishing reportado", "ok", "1 coincidencia entre 393,406 de Phishing.Database"),
             Fuente("Sitios web", "omitida", "no se visitó ninguno; con --web se revisan, y también las plataformas gratuitas")]
c = Console(record=True, width=92, force_terminal=True, color_system="truecolor", highlight=False, file=open("/dev/null", "w"))
banner(c, animar=False)
rotulo(c, "Objetivo")
c.print(Text("  ").append(OBJETIVO, f"bold {CIPHER}").append("   México · perfil normal", SLATE))
mostrar(c, a)
tema = TerminalTheme((6, 17, 40), (243, 246, 248), [(6, 17, 40)] * 8, [(243, 246, 248)] * 8)
c.save_svg("docs/captura.svg", title="senuelo miempresa.example", theme=tema)
