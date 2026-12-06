"""Fin de soporte (RF-18) contra el snapshot de endoflife.date dentro de warscan-db.

La fecha de referencia es la de la imagen de bases (su etiqueta AAAA-MM-DD), no la del
reloj: así una corrida con bases congeladas da siempre el mismo resultado (AC-T3).
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path

# componente del stack → producto de endoflife.date (Java se configura aparte)
PRODUCTS = {
    "spring-boot": "spring-boot",
    "spring-framework": "spring-framework",
    "spring-security": "spring-security",
    "tomcat": "tomcat",
    "angular": "angular",
}
DEFAULT_JAVA_PRODUCT = "eclipse-temurin"  # decidido por el propietario, 6-dic-2026
LABELS = {"spring-boot": "Spring Boot", "spring-framework": "Spring Framework",
          "spring-security": "Spring Security", "tomcat": "Tomcat embebido",
          "angular": "Angular", "java": "Java"}


@dataclass(frozen=True)
class EolStatus:
    componente: str
    producto: str
    version: str
    linea: str | None
    eol: bool | None          # None = sin datos
    eol_desde: str | None
    soporte_extendido_hasta: str | None
    ultima_de_la_linea: str | None
    fuente: str = "endoflife.date"


class EolDb:
    def __init__(self, db_dir: Path, ref_date: dt.date) -> None:
        self.dir = db_dir / "eol"
        self.ref = ref_date
        self._cache: dict[str, list[dict] | None] = {}

    @property
    def available(self) -> bool:
        return self.dir.is_dir() and any(self.dir.glob("*.json"))

    def releases(self, product: str) -> list[dict] | None:
        if product not in self._cache:
            f = self.dir / f"{product}.json"
            if not f.is_file():
                self._cache[product] = None
            else:
                doc = json.loads(f.read_text(encoding="utf-8"))
                self._cache[product] = (doc.get("result") or {}).get("releases") or []
        return self._cache[product]

    def status(self, component: str, product: str, version: str) -> EolStatus:
        rel = self.releases(product)
        parts = version.split(".")
        cands = [".".join(parts[:2]), parts[0]] if len(parts) > 1 else [parts[0]]
        if product.endswith("jdk") and parts[0] == "1" and len(parts) > 1:
            cands = [parts[1]]     # 1.8 → 8
        match = None
        for c in cands:
            match = next((r for r in rel or [] if str(r.get("name")) == c), None)
            if match:
                break
        if match is None:
            return EolStatus(component, product, version, None, None, None, None, None)
        eol_from = match.get("eolFrom")
        if eol_from:
            eol = dt.date.fromisoformat(eol_from) <= self.ref
        else:
            eol = bool(match.get("isEol")) if isinstance(match.get("isEol"), bool) else False
        latest = (match.get("latest") or {}).get("name")
        return EolStatus(component, product, version, str(match.get("name")), eol, eol_from,
                         match.get("eoesFrom"), latest)


def reference_date(db_dir: Path, fallback: dt.date | None = None) -> tuple[dt.date, str]:
    """Fecha de la etiqueta de warscan-db; si no es una fecha, la de hoy (y se avisa)."""
    m = db_dir / "db-manifest.json"
    if m.is_file():
        tag = json.loads(m.read_text(encoding="utf-8")).get("tag", "")
        try:
            return dt.date.fromisoformat(tag), "etiqueta de warscan-db"
        except ValueError:
            pass
    return fallback or dt.date.today(), "fecha de ejecución (bases sin fecha)"
