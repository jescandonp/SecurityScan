"""Capa 2 de ajuste (spec v2 §6.2): sobreescrituras por proyecto en /overrides/<PROYECTO>.yaml.

```yaml
project: SICobertura
rules:
  - match: { library: "org.yaml:snakeyaml" }          # g:a exacto (o solo artifactId)
    severity: medium                                   # critical|high|medium|low|info (o en español)
    reason: "CVE-2022-1471 solo aplica a YAML no confiable"
    author: jescandon
    expires: 2027-06-30
  - match: { library_group: "org.springframework", line: "5.3" }
    severity: high
    reason: "Línea sin soporte OSS"
    expires: 2027-06-30
  - match: { cve: "CVE-2016-1000027" }
    severity: low
    reason: "HttpInvoker no se usa"
    expires: 2027-06-30
```

Reglas: todas las claves de `match` deben cumplirse; gana la PRIMERA regla que coincide; `reason`
y `severity` son obligatorias; una regla vencida se ignora con advertencia; nunca baja un CVE en KEV.
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from pathlib import Path

from .depagg import ORDER, CveRow

SEVERITY_ALIASES = {
    "critical": "critica", "critica": "critica", "crítica": "critica",
    "high": "alta", "alta": "alta",
    "medium": "media", "media": "media",
    "low": "baja", "baja": "baja",
    "info": "informativa", "informational": "informativa", "informativa": "informativa",
}
MATCH_KEYS = {"library", "library_group", "line", "cve"}


class OverrideError(ValueError):
    pass


@dataclass
class Rule:
    index: int
    match: dict
    severity: str
    reason: str
    author: str | None
    expires: dt.date | None

    def matches(self, row: CveRow) -> bool:
        m = self.match
        group, _, art = row.library.rpartition(":")
        if "library" in m:
            want = str(m["library"])
            if want != row.library and not (":" not in want and want == art):
                return False
        if "library_group" in m:
            g = str(m["library_group"])
            if not (group == g or group.startswith(g + ".")):
                return False
        if "line" in m:
            line = str(m["line"])
            if not (row.version == line or re.match(re.escape(line) + r"[.\-]", row.version)):
                return False
        if "cve" in m and str(m["cve"]).upper() != row.cve.upper():
            return False
        return True


def _date(value, idx: int) -> dt.date | None:
    if value is None:
        return None
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise OverrideError(f"regla {idx}: expires inválido ({value!r}); use AAAA-MM-DD") from exc


def parse(data: dict) -> list[Rule]:
    if not isinstance(data, dict):
        raise OverrideError("el archivo debe ser un mapa con la clave rules")
    rules = []
    for i, r in enumerate(data.get("rules") or [], 1):
        if not isinstance(r, dict):
            raise OverrideError(f"regla {i}: debe ser un mapa")
        match = r.get("match")
        if not isinstance(match, dict) or not match or set(match) - MATCH_KEYS:
            raise OverrideError(f"regla {i}: match debe usar solo {sorted(MATCH_KEYS)}")
        if "line" in match and "library_group" not in match and "library" not in match:
            raise OverrideError(f"regla {i}: line requiere library o library_group")
        sev = SEVERITY_ALIASES.get(str(r.get("severity", "")).strip().lower())
        if sev is None:
            raise OverrideError(f"regla {i}: severity inválida ({r.get('severity')!r})")
        reason = str(r.get("reason") or "").strip()
        if not reason:
            raise OverrideError(f"regla {i}: reason (justificación) es obligatoria")
        rules.append(Rule(i, match, sev, reason, r.get("author"), _date(r.get("expires"), i)))
    return rules


def load(overrides_dir: Path, project: str) -> tuple[list[Rule], Path | None]:
    """Busca <proyecto>.yaml (tal cual y en minúsculas). Sin archivo → sin reglas."""
    import yaml

    for name in dict.fromkeys((project, project.lower())):
        if not re.fullmatch(r"[\w.\-]+", name):
            raise OverrideError(f"nombre de proyecto inválido: {name!r}")
        for ext in (".yaml", ".yml"):
            f = overrides_dir / f"{name}{ext}"
            if f.is_file():
                try:
                    data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
                except yaml.YAMLError as exc:
                    raise OverrideError(f"{f.name}: YAML inválido") from exc
                return parse(data), f
    return [], None


def apply(rows: list[CveRow], rules: list[Rule], today: dt.date) -> dict:
    """Aplica la primera regla vigente que coincide con cada fila. Devuelve un resumen."""
    expired = [r for r in rules if r.expires and r.expires < today]
    active = [r for r in rules if r not in expired]
    used: dict[int, int] = {}
    kev_blocked = 0
    for row in rows:
        rule = next((r for r in active if r.matches(row)), None)
        if rule is None:
            continue
        if row.kev and ORDER[rule.severity] < ORDER[row.severity_adjusted]:
            kev_blocked += 1
            row.justificacion.append(f"override {rule.index} ignorado: el CVE está en KEV")
            continue
        used[rule.index] = used.get(rule.index, 0) + 1
        row.severity_adjusted = rule.severity
        row.regla_ajuste.append(f"P-{rule.index:02d}")
        who = f" ({rule.author})" if rule.author else ""
        row.justificacion.append(f"P-{rule.index:02d} proyecto{who}: {rule.reason}")
    return {
        "reglas": len(rules),
        "vencidas": [{"regla": r.index, "expires": r.expires.isoformat()} for r in expired],
        "aplicadas": {f"P-{k:02d}": v for k, v in sorted(used.items())},
        "sin_uso": [f"P-{r.index:02d}" for r in active if r.index not in used],
        "bloqueadas_por_kev": kev_blocked,
    }
