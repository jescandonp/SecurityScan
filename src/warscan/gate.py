"""Compuerta: decide el código de salida final a partir de los estados (spec v2 §5.5).

Precedencia: 5 (confidencialidad) > 3 (etapa obligatoria) > 2 (uso/config) > 1 (umbral)
> 4 (etapa opcional) > 0. Umbral (código 1): política `gate:` de warscan.yaml sobre findings.json
y diff.json, menos las supresiones vigentes del proyecto.
"""
from __future__ import annotations

from typing import Any

from .status import FALLO, VIOLACION

# Etapas cuya ausencia invalida la corrida.
REQUIRED_PRESENT = ("canary-check",)


def decide(states: dict[str, dict[str, Any]], usage_error: bool = False,
           threshold_breached: bool = False) -> tuple[int, list[str]]:
    reasons: list[str] = []
    codes: set[int] = set()
    for name, st in sorted(states.items()):
        res = st.get("resultado")
        if res == VIOLACION:
            codes.add(5)
            reasons.append(f"{name}: violación de confidencialidad")
        elif res == FALLO:
            if (st.get("detalles") or {}).get("uso"):
                codes.add(2)
                reasons.append(f"{name}: error de uso o configuración")
            elif st.get("obligatoria", True):
                codes.add(3)
                reasons.append(f"{name}: falló (obligatoria)")
            else:
                codes.add(4)
                reasons.append(f"{name}: falló (opcional)")
    for name in REQUIRED_PRESENT:
        if name not in states:
            codes.add(3)
            reasons.append(f"{name}: no se ejecutó")
    if usage_error:
        codes.add(2)
    if threshold_breached:
        codes.add(1)
    for code in (5, 3, 2, 1, 4):
        if code in codes:
            return code, reasons
    return 0, reasons


# ---------------------------------------------------------------- umbrales (Fase 6, RF-53)

DEFAULT_POLICY = {"mode": "no_regression", "fail_on": ["critica", "alta"], "fail_on_kev": True}
_SEV = {"critical": "critica", "critica": "critica", "crítica": "critica", "high": "alta", "alta": "alta",
        "medium": "media", "media": "media", "low": "baja", "baja": "baja", "info": "informativa",
        "informativa": "informativa"}


class PolicyError(ValueError):
    pass


def policy(cfg: dict | None) -> dict:
    """`gate:` de warscan.yaml. mode: no_regression (solo nuevos) | absolute | off."""
    raw = dict(DEFAULT_POLICY, **((cfg or {}).get("gate") or {}))
    if raw["mode"] not in ("no_regression", "absolute", "off"):
        raise PolicyError(f"gate.mode inválido: {raw['mode']}")
    try:
        sev = [_SEV[str(s).lower()] for s in raw.get("fail_on") or []]
    except KeyError as exc:
        raise PolicyError(f"gate.fail_on inválido: {exc}") from None
    return {"mode": raw["mode"], "fail_on": sev, "fail_on_kev": bool(raw.get("fail_on_kev"))}


def merge_suppress(*docs) -> dict:
    """Une las listas `suppress:` del YAML del proyecto y de `<proyecto>.supresiones.yaml` (consola)."""
    items: list = []
    for d in docs:
        if d is None:
            continue
        if not isinstance(d, dict):
            raise PolicyError("archivo de supresiones inválido: se espera un mapa con 'suppress:'")
        items += d.get("suppress") or []
    return {"suppress": items}


def suppressions(doc: dict | None, today) -> tuple[list[dict], list[dict]]:
    """`suppress:` del YAML del proyecto: id, huella o cve + reason + expires (obligatorios).
    Devuelve (vigentes, vencidas). Una vencida no suprime (reactiva el hallazgo)."""
    import datetime as dt
    active, expired = [], []
    for i, s in enumerate((doc or {}).get("suppress") or [], 1):
        if not isinstance(s, dict) or not any(s.get(k) for k in ("id", "fingerprint", "cve")):
            raise PolicyError(f"suppress[{i}]: falta id, fingerprint o cve")
        if not s.get("reason") or not s.get("expires"):
            raise PolicyError(f"suppress[{i}]: reason y expires son obligatorios")
        exp = s["expires"] if isinstance(s["expires"], dt.date) else dt.date.fromisoformat(str(s["expires"]))
        (expired if exp < today else active).append({**s, "expires": exp.isoformat(), "indice": i})
    return active, expired


def _suppressed(f: dict, sup: list[dict]) -> bool:
    cves = {s["cve"] for s in sup if s.get("cve")}
    if f.get("cves") and set(f["cves"]) <= cves:
        return True    # todos sus CVE suprimidos
    return any((s.get("id") and s["id"] == f["id"]) or
               (s.get("fingerprint") and s["fingerprint"] == f.get("fingerprint")) for s in sup)


def evaluate_thresholds(findings_doc: dict | None, diff_doc: dict | None, pol: dict,
                        sup: list[dict]) -> tuple[bool, list[str]]:
    if pol["mode"] == "off" or not findings_doc:
        return False, []
    active = [f for f in findings_doc.get("findings") or [] if not f.get("positive_control")]
    if pol["mode"] == "no_regression" and diff_doc:
        new_fp = {f["huella"] for f in diff_doc["hallazgos"]["nuevos"]}
        changed = {c["id"] for c in diff_doc["hallazgos"]["cambio_severidad"]
                   if _rank(c["ahora"]) < _rank(c["antes"])}
        pool = [f for f in active if f["fingerprint"] in new_fp or f["id"] in changed]
        new_cves = {c["cve"] for c in diff_doc["cve"]["nuevos_por_codigo"] + diff_doc["cve"]["nuevos_por_base"]}
        scope = "nuevos"
    elif pol["mode"] == "no_regression":
        # Sin corrida base no hay «nuevos» que medir: se informa y no se aplica umbral (S-57).
        return False, ["umbral no evaluado: modo no_regression sin corrida base (--baseline)"]
    else:   # absolute: cuenta todo
        pool = active
        new_cves = {c["cve"] for c in findings_doc.get("cves") or []}
        scope = "todos"
    pool = [f for f in pool if not _suppressed(f, sup)]
    reasons = []
    bad = [f for f in pool if f["severity_adjusted"] in pol["fail_on"]]
    if bad:
        reasons.append(f"umbral: {len(bad)} hallazgos {scope} con severidad {', '.join(pol['fail_on'])}: "
                       + ", ".join(f["id"] for f in bad[:10]))
    if pol["fail_on_kev"]:
        kev = sorted({c["cve"] for c in findings_doc.get("cves") or [] if c.get("kev") and c["cve"] in new_cves
                      and not any(s.get("cve") == c["cve"] for s in sup)})
        if kev:
            reasons.append(f"umbral: CVE en KEV ({scope}): {', '.join(kev[:10])}")
    return bool(reasons), reasons


def _rank(sev: str) -> int:
    return ("critica", "alta", "media", "baja", "informativa").index(sev)
