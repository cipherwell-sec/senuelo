"""HTTP mínimo para las fuentes públicas."""

from __future__ import annotations

import json
import urllib.request

AGENTE = "Mozilla/5.0"


def bajar(url: str, espera: float = 15, tope: int = 60_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/rdap+json, application/json, */*"})
    with urllib.request.urlopen(req, timeout=espera) as r:
        cuerpo = r.read(tope + 1)
    if len(cuerpo) > tope:
        raise ValueError("respuesta demasiado grande")
    return cuerpo


def bajar_json(url: str, espera: float = 15):
    return json.loads(bajar(url, espera))
