"""Consulta directa a la base pública de crt.sh.

Su página web falla seguido; su base de datos, que es la misma, casi siempre
contesta. Es un servicio gratuito y muy cargado: aquí se le hace UNA consulta
por análisis, por el camino barato (índice de palabras, no búsqueda de texto).

Solo se implementa lo mínimo del protocolo de PostgreSQL: entrar como invitado
y leer filas de texto. Así no hace falta instalar un cliente completo.
"""

from __future__ import annotations

import socket
import ssl
import struct
import time

SERVIDOR = ("crt.sh", 5432)
_TOPE = 40_000_000
_SIN_REVISAR_FECHA = 0x200000  # X509_V_FLAG_NO_CHECK_TIME, de OpenSSL


class CrtshError(OSError):
    pass


def _parametros(**kv: str) -> bytes:
    cuerpo = struct.pack("!I", 196608) + b"".join(f"{k}\0{v}\0".encode() for k, v in kv.items()) + b"\0"
    return struct.pack("!I", len(cuerpo) + 4) + cuerpo


def _campos(cuerpo: bytes) -> list[str]:
    """Una fila (DataRow): cuántos campos, y cada uno con su largo; -1 es nulo."""
    n, i, out = struct.unpack_from("!H", cuerpo)[0], 2, []
    for _ in range(n):
        largo = struct.unpack_from("!i", cuerpo, i)[0]
        i += 4
        out.append("" if largo < 0 else cuerpo[i:i + largo].decode("utf-8", "replace"))
        i += max(largo, 0)
    return out


def leer_filas(leer, limite: float) -> list[list[str]]:
    """Lee mensajes hasta que el servidor dice que terminó. `leer(n)` devuelve n bytes."""
    filas, total = [], 0
    while True:
        if time.monotonic() > limite:
            raise CrtshError("tardó demasiado")
        tipo, largo = struct.unpack("!cI", leer(5))
        total += largo
        if largo < 4 or total > _TOPE:
            raise CrtshError("respuesta fuera de lo normal")
        cuerpo = leer(largo - 4)
        if tipo == b"D":
            filas.append(_campos(cuerpo))
        elif tipo == b"E":
            partes = {p[:1]: p[1:] for p in cuerpo.decode("utf-8", "replace").split("\0") if p}
            raise CrtshError(partes.get("M", "error")[:80])
        elif tipo == b"R" and struct.unpack_from("!I", cuerpo)[0] != 0:
            raise CrtshError("pidió contraseña")
        elif tipo == b"Z":
            return filas


def _cifrado() -> ssl.SSLContext:
    """El certificado de este puerto lleva tiempo vencido. Se perdona solo eso:
    la firma de la autoridad y el nombre crt.sh se siguen exigiendo."""
    ctx = ssl.create_default_context()
    ctx.verify_flags |= _SIN_REVISAR_FECHA
    return ctx


def consultar(sql: str, espera: float = 35) -> list[list[str]]:
    limite = time.monotonic() + espera
    with socket.create_connection(SERVIDOR, 8) as crudo:
        crudo.sendall(struct.pack("!II", 8, 80877103))  # ¿aceptas cifrado?
        if crudo.recv(1) != b"S":
            raise CrtshError("no aceptó una conexión cifrada")
        with _cifrado().wrap_socket(crudo, server_hostname=SERVIDOR[0]) as s:
            s.settimeout(espera)
            with s.makefile("rb") as f:
                def leer(n: int) -> bytes:
                    b = f.read(n)
                    if len(b) < n:
                        raise CrtshError("cortó la conexión")
                    return b

                s.sendall(_parametros(user="guest", database="certwatch", application_name="senuelo"))
                leer_filas(leer, limite)
                q = sql.encode() + b"\0"
                s.sendall(b"Q" + struct.pack("!I", len(q) + 4) + q)
                filas = leer_filas(leer, limite)
                s.sendall(b"X" + struct.pack("!I", 4))
                return filas


def nombres(marca: str) -> list[dict]:
    """Nombres en los que alguna parte empieza con la marca, con certificado vigente o vencido hace menos de 90 días.

    Los vencidos importan: un dominio puede seguir registrado, y volver a usarse, después del primer ataque.
    """
    if not marca.replace("-", "").isalnum() or not marca.isascii():
        raise ValueError(marca)  # va dentro del SQL: solo letras, números y guiones
    sql = f"""SELECT lower(ci.NAME_VALUE), min(x509_notBefore(ci.CERTIFICATE))::date,
            max(coalesce(x509_notAfter(ci.CERTIFICATE), 'infinity'::timestamp)) < now() AT TIME ZONE 'UTC'
        FROM certificate_and_identities ci
        WHERE to_tsquery('certwatch', '''{marca}'':*') @@ identities(ci.CERTIFICATE)
          AND ci.NAME_VALUE ILIKE '%{marca}%'
          AND coalesce(x509_notAfter(ci.CERTIFICATE), 'infinity'::timestamp) >= now() AT TIME ZONE 'UTC' - interval '90 days'
        GROUP BY 1 LIMIT 20000"""
    return [{"name_value": n, "not_before": f, "vencido": v == "t"} for n, f, v in consultar(sql)]
