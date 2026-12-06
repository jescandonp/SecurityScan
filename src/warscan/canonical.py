"""Modelo canónico de la corrida (v1.0 §7.4, RF-42; spec v2 §5.4): /work/findings.json.

Une los hallazgos de todas las etapas, los hallazgos manuales del proyecto (`manual:` en
overrides/<PROYECTO>.yaml, origen «manual», AC-B3), las filas CVE, el stack, la configuración
sensible ya enmascarada, la lista de verificación manual y RunMeta. Es la única fuente de los
informes (MD, Excel, SARIF, HTML, PDF), así que todos muestran los mismos conteos (AC-P3).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import tomllib
from pathlib import Path

from . import __version__
from .findings import SEVERITIES, Finding

SCHEMA_VERSION = "1.0"
ORDER = {s: i for i, s in enumerate(SEVERITIES)}

# Equivalencia con los IDs de la revisión de referencia (v1.0 §4.3; S-43).
REFERENCE_IDS = {
    "CFG-SEC-OFF": "CFG-01", "CFG-PROFILES": "CFG-01 / CFG-06", "CFG-CRED-LITERAL": "CFG-02",
    "CFG-CORS": "CFG-03", "CFG-ACTUATOR": "CFG-04", "CFG-SWAGGER": "CFG-05", "CFG-LOGGING": "CFG-06",
    "CFG-TLS": "COD-03", "CFG-PROD-DEFAULTS": "controles positivos", "FRT-LIB-xlsx": "FRT-01",
    "FRT-HEADERS": "FRT-02", "FRT-TOKEN-STORAGE": "COD-04", "LIC-COPYLEFT": "LIC-01", "SQL-DELTA": "SQL-01",
    "MNT-RUIDO": "MNT-01", "ARQ-SNAPSHOT": "ARQ-02", "COD-SQL-DINAMICO": "COD-01 / COD-02",
    "COD-TLS-CONFIA-TODO": "COD-03", "COD-XML-XXE": "COD-05", "COD-ENTIDADES": "COD-06 / COD-07",
    "COD-CORREO-HTML": "COD-08", "COD-TOSTRING-CRED": "COD-09",
}
_SEV_IN = {"critical": "critica", "crítica": "critica", "critica": "critica", "high": "alta", "alta": "alta",
           "medium": "media", "media": "media", "low": "baja", "baja": "baja", "info": "informativa",
           "informativa": "informativa"}


class ManualError(ValueError):
    pass


def _load(f: Path, default):
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else default


def manual_findings(ov_file: Path | None) -> list[dict]:
    """Hallazgos de la lista de verificación manual que el revisor cargó en el YAML del proyecto."""
    if not ov_file or not ov_file.is_file():
        return []
    import yaml
    doc = yaml.safe_load(ov_file.read_text(encoding="utf-8")) or {}
    out = []
    for i, m in enumerate(doc.get("manual") or [], 1):
        if not isinstance(m, dict) or not m.get("id") or not m.get("title"):
            raise ManualError(f"manual[{i}]: faltan id o title")
        sev = _SEV_IN.get(str(m.get("severity", "")).lower())
        if not sev:
            raise ManualError(f"manual[{i}]: severidad inválida")
        f = Finding(id=str(m["id"]), category=str(m.get("category") or str(m["id"]).split("-")[0]).upper(),
                    severity_raw=sev, title=str(m["title"]), description=str(m.get("description", "")),
                    components=[str(c) for c in m.get("components") or []],
                    recommendation=str(m.get("recommendation", "")), sources=["manual"],
                    evidence=[{"nota": str(m["evidence"])}] if m.get("evidence") else [],
                    severity_adjusted=sev, adjust_reason=m.get("reason"))
        out.append({**f.__dict__, "origen": "manual", "autor": m.get("author")})
    return out


def _finding_dicts(work: Path) -> list[dict]:
    rows = []
    fdir = work / "findings"
    for f in sorted(fdir.glob("*.json")) if fdir.is_dir() else []:
        for d in json.loads(f.read_text(encoding="utf-8")):
            d.setdefault("origen", "automatico")
            d["etapa"] = f.stem
            rows.append(d)
    return rows


def _tools(lock: Path) -> dict[str, str]:
    if not lock.is_file():
        return {}
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    return {k: v.get("version", "?") for k, v in sorted((data.get("tools") or {}).items())}


def _image_ids() -> dict[str, str]:
    raw = os.environ.get("WARSCAN_IMAGE_IDS", "")
    return dict(p.split("=", 1) for p in raw.split(";") if "=" in p)


def _version_guess(manifest: dict) -> str:
    import os
    import re
    given = os.environ.get("DELIVERY_VERSION", "").strip()
    if given:                                   # la bandeja la toma del nombre de la carpeta
        return given
    for w in manifest.get("wars") or []:
        m = re.search(r"-(\d+(?:\.\d+)+)(?:[-.][A-Za-z0-9]+)?\.war$", w.get("nombre") or "")
        if m:
            return m.group(1)
    return "sin versión"


def summarize(findings: list[dict], cves: list[dict]) -> dict:
    active = [f for f in findings if not f.get("positive_control")]
    by_sev = {s: sum(1 for f in active if f["severity_adjusted"] == s) for s in SEVERITIES}
    by_cat: dict[str, int] = {}
    for f in active:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    scanner = [c for c in cves if c.get("source") != "trivy-front"]
    heur = [c for c in cves if c.get("source") == "trivy-front"]
    def count(rows, k):
        out = {s: sum(1 for c in rows if c.get(k) == s) for s in (*SEVERITIES, "desconocida")}
        if not out["desconocida"]:
            del out["desconocida"]
        return out
    return {
        "hallazgos": len(active), "controles_positivos": len(findings) - len(active),
        "por_severidad": by_sev, "por_categoria": dict(sorted(by_cat.items())),
        "a_confirmar": sum(1 for f in active if f.get("needs_confirmation")),
        "manuales": sum(1 for f in findings if f.get("origen") == "manual"),
        "cve_filas": len(scanner), "cve_distintos": len({c["cve"] for c in scanner}),
        "cve_por_severidad_escaner": count(scanner, "severity_scanner"),
        "cve_por_severidad_ajustada": count(scanner, "severity_adjusted"),
        "cve_kev": sum(1 for c in scanner if c.get("kev")),
        "cve_filas_heuristicas": len(heur),
        "cve_heuristicas_por_severidad_escaner": count(heur, "severity_scanner"),
    }


def build(work: Path, db: Path, project: str, ov_file: Path | None, checklist: list[dict]) -> dict:
    manifest = _load(work / "manifest.json", {})
    states = {p.stem: _load(p, {}) for p in sorted((work / "status").glob("*.json"))} \
        if (work / "status").is_dir() else {}
    manual = manual_findings(ov_file)
    findings = _finding_dicts(work) + manual
    loaded = {m["id"] for m in manual}
    checklist = [c for c in checklist if not any(r.strip() in loaded for r in c["referencia"].split("/"))]
    for f in findings:
        f["severity_adjusted"] = f.get("severity_adjusted") or f["severity_raw"]
        f["referencia"] = REFERENCE_IDS.get(f["id"])
    findings.sort(key=lambda f: (f.get("positive_control", False), ORDER[f["severity_adjusted"]],
                                 f["category"], f["id"]))
    cves = _load(work / "cve_detalle.json", [])
    stack = [{"war": s.get("war"), "context_root": s.get("context_root"), "framework": s.get("framework"),
              "java_class_major": s.get("java_class_major"), "java": s.get("java"), "server": s.get("servidor"),
              "execution_target": s.get("execution_target"), "prod_db": s.get("bd_prod"),
              "profiles": s.get("perfiles") or [], "default_profile": s.get("perfil_por_defecto"),
              "tipo": s.get("tipo"), "front": s.get("front")} for s in _load(work / "stack.json", [])]
    lock = Path(os.environ.get("WARSCAN_VERSIONS_LOCK", "/opt/warscan/versions.lock"))
    if not lock.is_file():
        lock = Path(__file__).resolve().parents[2] / "versions.lock"
    dbm = _load(db / "db-manifest.json", {})
    sast_state = states.get("sast", {}).get("detalles", {}) or {}
    run_meta = {
        "warscan": __version__, "esquema": SCHEMA_VERSION, "proyecto": project,
        "version_entrega": _version_guess(manifest), "tipo_entrega": manifest.get("tipo_entrega"),
        "generado": dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat(),
        "entradas": [{"ruta": e.get("ruta"), "sha256": e.get("sha256"), "bytes": e.get("bytes")}
                     for e in manifest.get("entradas") or []],
        "herramientas": _tools(lock), "imagenes": _image_ids(),
        "bases": {"etiqueta": dbm.get("tag"), "detalle": dbm.get("bases") or {},
                  "eol_fecha_referencia": manifest.get("eol_fecha_referencia")},
        "sast": {"motor": os.environ.get("SAST_ENGINE", "semgrep"),
                 "reglas_comunitarias": os.environ.get("SAST_RULES_COMMUNITY", "on") != "off",
                 "detalle": {k: v for k, v in sast_state.items() if k in ("reglas", "commit_comunitarias")}},
        "prefijo_paquete": manifest.get("org_prefix"), "prefijo_origen": manifest.get("org_prefix_origen"),
        "etapas": {k: {"resultado": v.get("resultado"), "duracion_s": v.get("duracion_s"),
                       "obligatoria": v.get("obligatoria"), "imagen": v.get("imagen")}
                   for k, v in states.items()},
    }
    return {
        "schema_version": SCHEMA_VERSION, "run_meta": run_meta,
        "resumen": summarize(findings, cves), "findings": findings, "cves": cves, "stack": stack,
        "config_secretos": _load(work / "config_secretos.json", []),
        "spotbugs_seguridad": _load(work / "spotbugs_seguridad.json", []),
        "verificacion_manual": checklist,
        "sql": _load(work / "sql_resumen.json", {}),
        "eol": _load(work / "eol.json", []),
    }
