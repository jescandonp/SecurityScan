"""Comparación entre dos corridas (RF-50…RF-52; AC-T4).

Hallazgos: por huella estable (DEP: librería; resto: ID descriptivo). Clasifica en nuevos,
resueltos, persistentes y cambio de severidad (cruda o ajustada).
CVE: por (CVE, librería). Un par nuevo sobre la MISMA librería y versión es «actualización de la
base de CVE»; si la versión de la librería cambió, es «cambio de versión» (de X a Y); el resto es
nuevo por código. Solo lectura de dos findings.json; sin red.
"""
from __future__ import annotations

import json
from pathlib import Path

from .reportcommon import SEV_LABEL


def key(f: dict) -> str:
    return f"DEP|{f['fingerprint']}" if f["category"] == "DEP" else f"{f['category']}|{f['id']}"


def _active(doc: dict) -> dict[str, dict]:
    return {key(f): f for f in doc.get("findings") or [] if not f.get("positive_control")}


def compare(old: dict, new: dict) -> dict:
    a, b = _active(old), _active(new)
    nuevos = [b[k] for k in sorted(b.keys() - a.keys())]
    resueltos = [a[k] for k in sorted(a.keys() - b.keys())]
    persist, sev_change = [], []
    for k in sorted(a.keys() & b.keys()):
        fo, fn = a[k], b[k]
        persist.append(fn)
        if fo["severity_adjusted"] != fn["severity_adjusted"] or fo["severity_raw"] != fn["severity_raw"]:
            sev_change.append({"id": fn["id"], "titulo": fn["title"], "antes": fo["severity_adjusted"],
                               "ahora": fn["severity_adjusted"], "antes_escaner": fo["severity_raw"],
                               "ahora_escaner": fn["severity_raw"]})
    # CVE
    ca = {(c["cve"], c["library"]): c for c in old.get("cves") or []}
    cb = {(c["cve"], c["library"]): c for c in new.get("cves") or []}
    lib_versions_old: dict[str, set[str]] = {}
    for c in ca.values():
        lib_versions_old.setdefault(c["library"], set()).add(c["version"])
    cve_new_code, cve_new_db = [], []
    for k in sorted(cb.keys() - ca.keys()):
        c = cb[k]
        target = cve_new_db if c["version"] in lib_versions_old.get(c["library"], set()) else cve_new_code
        target.append(c)
    cve_resolved = [ca[k] for k in sorted(ca.keys() - cb.keys())]
    versions_new: dict[str, set[str]] = {}
    for c in cb.values():
        versions_new.setdefault(c["library"], set()).add(c["version"])
    version_changes = [{"libreria": lib, "de": ", ".join(sorted(lib_versions_old[lib])),
                        "a": ", ".join(sorted(versions_new[lib]))}
                       for lib in sorted(lib_versions_old.keys() & versions_new.keys())
                       if lib_versions_old[lib] != versions_new[lib]]
    slim = lambda f: {"id": f["id"], "titulo": f["title"], "severidad": f["severity_adjusted"],  # noqa: E731
                      "categoria": f["category"], "huella": f["fingerprint"], "cves": f.get("cves") or [],
                      "componentes": f.get("components") or []}
    slim_cve = lambda c: {"cve": c["cve"], "libreria": c["library"], "version": c["version"],  # noqa: E731
                          "severidad": c["severity_adjusted"], "kev": bool(c.get("kev"))}
    out = {
        "base": {"proyecto": old["run_meta"].get("proyecto"), "version": old["run_meta"].get("version_entrega"),
                 "generado": old["run_meta"].get("generado"), "bases": old["run_meta"]["bases"].get("etiqueta")},
        "actual": {"proyecto": new["run_meta"].get("proyecto"), "version": new["run_meta"].get("version_entrega"),
                   "generado": new["run_meta"].get("generado"), "bases": new["run_meta"]["bases"].get("etiqueta")},
        "hallazgos": {"nuevos": [slim(f) for f in nuevos], "resueltos": [slim(f) for f in resueltos],
                      "persistentes": [slim(f) for f in persist], "cambio_severidad": sev_change},
        "cve": {"nuevos_por_codigo": [slim_cve(c) for c in cve_new_code],
                "nuevos_por_base": [slim_cve(c) for c in cve_new_db],
                "resueltos": [slim_cve(c) for c in cve_resolved], "cambio_version": version_changes},
    }
    out["totales"] = {"nuevos": len(nuevos), "resueltos": len(resueltos), "persistentes": len(persist),
                      "cambio_severidad": len(sev_change), "cve_nuevos_por_codigo": len(cve_new_code),
                      "cve_nuevos_por_base": len(cve_new_db), "cve_resueltos": len(cve_resolved),
                      "cambio_version": len(version_changes)}
    out["sin_cambios"] = not any(v for k, v in out["totales"].items() if k != "persistentes")
    return out


def render_md(d: dict) -> str:
    t = d["totales"]
    L = [f"# Diferencias: {d['actual']['proyecto']} {d['base']['version']} → {d['actual']['version']}", "",
         f"Base: {d['base']['generado']} (bases {d['base']['bases']}). Actual: {d['actual']['generado']} "
         f"(bases {d['actual']['bases']}).", ""]
    if d["sin_cambios"]:
        L += ["**Sin cambios** frente a la corrida base.", ""]
    L += ["| Categoría | Total |", "|---|---|"] + [f"| {k.replace('_', ' ')} | {v} |" for k, v in t.items()] + [""]
    for title, rows in (("Nuevos", d["hallazgos"]["nuevos"]), ("Resueltos", d["hallazgos"]["resueltos"])):
        L += [f"## {title} ({len(rows)})", ""]
        L += [f"- **{f['id']}** ({SEV_LABEL[f['severidad']]}): {f['titulo']}" for f in rows] or ["- Ninguno."]
        L += [""]
    L += [f"## Cambio de severidad ({t['cambio_severidad']})", ""]
    L += [f"- **{c['id']}**: {SEV_LABEL[c['antes']]} → {SEV_LABEL[c['ahora']]} (escáner "
          f"{SEV_LABEL[c['antes_escaner']]} → {SEV_LABEL[c['ahora_escaner']]})"
          for c in d["hallazgos"]["cambio_severidad"]] or ["- Ninguno."]
    L += ["", f"## Cambio de versión de librerías ({t['cambio_version']})", ""]
    L += [f"- {c['libreria']}: {c['de']} → {c['a']}" for c in d["cve"]["cambio_version"]] or ["- Ninguno."]
    L += ["", "## CVE", "",
          f"- Nuevos por cambio de código o de librerías: {t['cve_nuevos_por_codigo']}.",
          f"- Nuevos por actualización de la base de CVE (misma librería y versión): {t['cve_nuevos_por_base']}.",
          f"- Resueltos: {t['cve_resueltos']}.", ""]
    for c in d["cve"]["nuevos_por_codigo"][:50]:
        L += [f"- {c['cve']} en {c['libreria']} {c['version']} ({SEV_LABEL[c['severidad']]}"
              + (", KEV" if c["kev"] else "") + ")"]
    return "\n".join(L) + "\n"


def compare_files(old: Path, new: Path) -> dict:
    return compare(json.loads(old.read_text(encoding="utf-8")), json.loads(new.read_text(encoding="utf-8")))


def run() -> int:
    """Etapa `diff`: compara /work/findings.json con la corrida base (WARSCAN_BASELINE) si la hay."""
    import logging
    import os
    import time

    from . import paths, status
    log = logging.getLogger("warscan.diff")
    t0 = time.time()
    work = paths.work()
    (work / "diff.json").unlink(missing_ok=True)
    base = os.environ.get("WARSCAN_BASELINE", "").strip()
    if not base:
        status.write("diff", status.OMITIDA, started=t0, details={"nota": "sin corrida base (--baseline)"})
        return 0
    bp, cur = Path(base), work / "findings.json"
    try:
        old = json.loads(bp.read_text(encoding="utf-8"))
        if old.get("schema_version") != "1.0" or "findings" not in old:
            raise ValueError("no es un findings.json de warscan 1.0")
    except (OSError, ValueError) as exc:
        log.error("corrida base inválida: %s", exc.__class__.__name__)
        status.write("diff", status.FALLO, started=t0,
                     details={"error": f"corrida base inválida ({exc.__class__.__name__})", "uso": True})
        return 0
    if not cur.is_file():
        status.write("diff", status.FALLO, started=t0, details={"error": "falta findings.json (consolidate)"})
        return 0
    # La corrida base viene de /out (saneada): se sanea también la actual para comparar igual con igual
    # (p. ej. versiones de 4 números que el saneador trata como IP).
    from .masking import SecretRegistry, sanitize_text
    reg = SecretRegistry.load(paths.registry_file())
    d = compare(old, json.loads(sanitize_text(cur.read_text(encoding="utf-8"), reg)))
    (work / "diff.json").write_text(json.dumps(d, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                    encoding="utf-8")
    status.write("diff", status.OK, started=t0, details={"totales": d["totales"], "sin_cambios": d["sin_cambios"]})
    log.info("diff: %s", ", ".join(f"{k} {v}" for k, v in d["totales"].items()))
    return 0
