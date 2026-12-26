# Señuelo

Encuentra dominios **ya registrados** que se hacen pasar por una marca en Latinoamérica, y explica por qué cada uno es sospechoso.

![Señuelo analizando una empresa ficticia](docs/captura.svg)

Las herramientas de este tipo piensan en inglés: prueban `empresa-login.com` y `empresa-secure.com`. Aquí el fraude llega como `empresa-cfdi.com`, `soporteempresa.mx` o `dian-empresa.com.co`. Señuelo parte de [dnstwist](https://github.com/elceef/dnstwist) y le suma lo que falta:

- **Palabras señuelo en español**, comunes y de 17 países: SAT y CFDI en México, DIAN y PSE en Colombia, SUNAT y Yape en Perú.
- **Faltas de ortografía que suenan igual**: b/v, s/c/z, ll/y, h muda, ñ.
- **Terminaciones de la región**: `.com.mx`, `.com.co`, `.cl`, `.com.pe`.
- **Dominios que nadie adivina**: busca la marca entre unos 14 millones de dominios registrados en las últimas cuatro semanas, en los certificados públicos y en una lista de phishing ya reportado.
- **Plataformas gratuitas**: `empresa-clientes.vercel.app`, `empresa.pages.dev` y similares.
- **Tu dominio real**: revisa si alguien puede enviar correos haciéndose pasar por él, qué proveedor o filtro recibe su correo y qué cambiar para impedirlo.
- **Un puntaje que se explica**: cada punto trae su razón.
- **Lotes**: avisa si varios parecidos se registraron el mismo día con el mismo registrador.
- **Registros de la propia marca**: los separa para que no estorben.

## Instalar

Necesitas Python 3.11 o más nuevo, git y [pipx](https://pipx.pypa.io):

```bash
pipx install git+https://github.com/cipherwell-sec/senuelo
```

Cada versión se prueba en Linux y en Windows. En Windows, guarda el resultado con `--html`, `--csv` o `--json`: PowerShell puede dañar los acentos si usas `>`.

## Usar

```bash
senuelo empresa.com.mx
senuelo empresa.com --pais mx,co,pe          # un .com no dice de qué país es
senuelo empresa.com.mx --html informe.html   # también --json y --csv
senuelo empresa.com.mx --palabras mias.txt   # tus productos, filiales y campañas
senuelo empresa.com.mx --propios empresa.com,empresa.mx   # los que ya son tuyos
senuelo empresa.com.mx --web                 # visita los sitios y prueba plataformas gratuitas
```

| Perfil | Variantes aproximadas | Para qué |
|---|---|---|
| `--perfil rapido` | 800 | una mirada |
| `--perfil normal` | 3,000 | el de siempre |
| `--perfil profundo` | 20,000 | una marca que ya sufrió ataques |

El normal tarda cerca de un minuto. La primera vez baja unos 75 MB de listas y las guarda en `~/.cache/senuelo` (en Windows, `.cache\senuelo` dentro de tu carpeta de usuario); después las renueva una vez al día.

`senuelo --help` muestra todas las opciones.

## Cómo leer el resultado

El puntaje va de 0 a 100 y dice **qué revisar primero**. No prueba que haya fraude: un dominio parecido puede ser de otra empresa legítima.

| Nivel | Puntaje |
|---|---|
| Crítico | 70 o más |
| Alto | 50 a 69 |
| Medio | 30 a 49 |
| Bajo | menos de 30 |
| Propio | parece de la marca; confírmalo con ella |

Al final siempre viene **Fuentes**. Si una falla, lo dice: que crt.sh esté caído no significa que no haya nada. Cuando se cae, Señuelo usa la última respuesta que guardó y te avisa de qué fecha es.

## Qué contacta y qué no

| Servicio | Qué recibe |
|---|---|
| DNS cifrado de Cloudflare y Google | las variantes que se revisan |
| RDAP y WHOIS de cada registro | los dominios que sí existen |
| crt.sh | el nombre de la marca |
| Listas de [dominios nuevos](https://github.com/hagezi/nrd) y de [phishing reportado](https://github.com/Phishing-Database/Phishing.Database) | nada de tu marca: se bajan completas y se buscan en tu computadora |
| Plataformas gratuitas, solo con `--web` | nombres posibles, como `empresa-pagos.vercel.app` |
| **Los sitios sospechosos** | **nada**, salvo que uses `--web`: entonces ven tu IP |

- Con `--dns sistema` usas el DNS de tu red. Suele ser más lento, y si tu red filtra sitios maliciosos, los ocultará del resultado. Por lo mismo, evita Quad9 (`9.9.9.9`).
- `--sin-listas` evita bajar las listas.
- `--web` baja una página de cada sitio sin ejecutar nada, y se niega a conectarse a direcciones internas.
- Del WHOIS solo se guardan fecha y registrador. Los datos de quien registró el dominio se descartan.

Úsalo para proteger marcas propias o de clientes.

## Lo que no cubre

- **Páginas que no mencionan la marca en su dirección.** Un clon en `pagos-seguros-24.top` no sale, aunque copie tu sitio entero.
- **Terminaciones de país en la lista de dominios nuevos.** Registros como `.mx`, `.pe` o `.cl` no publican sus altas, así que llegan pocas. Ahí Señuelo depende de adivinar el nombre y de los certificados.
- **Marcas de menos de cuatro letras** en certificados y dominios nuevos: saldrían miles de dominios ajenos.
- Perfiles falsos en redes, apps falsas y anuncios.
- La fecha de registro en países sin consulta pública, como Guatemala, Panamá o Paraguay.

## Contribuir al diccionario

Es la parte más valiosa y la más fácil de mejorar. Está en [`senuelos.toml`](src/senuelo/datos/senuelos.toml). Si en tu país circula un fraude con una palabra que no está, agrégala con un ejemplo real.

```bash
git clone https://github.com/cipherwell-sec/senuelo && cd senuelo
uv venv && uv pip install -e '.[dev]' && .venv/bin/python -m pytest   # sin red, unos segundos
```

## Licencia

Código y diccionario: [Apache-2.0](LICENSE). El nombre y el logotipo de Cipherwell no están incluidos; ver [NOTICE](NOTICE).
