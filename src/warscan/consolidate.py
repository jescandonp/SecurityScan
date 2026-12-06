"""Etapa `consolidate` (imagen warscan-core). Fase 2: dependencias.

Lee raw/trivy y raw/grype (de `deps`), stack.json y eol.json (de `prepare`) y
/overrides/<PROYECTO>.yaml. Escribe /work/cve_detalle.json, /work/cve_resumen.json y
/work/findings/deps.json. Las demás categorías se suman en fases siguientes.
"""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from . import canonical, codefind, depagg, findings, overrides, paths, status, validate

log = logging.getLogger("warscan.consolidate")


def run() -> int:
    t0 = time.time()
    work = paths.work()
    project = os.environ.get("PROJECT", "default") or "default"
    ov_dir = Path(os.environ.get("WARSCAN_OVERRIDES", "/overrides"))
    try:
        rules, ov_file = overrides.load(ov_dir, project)
    except overrides.OverrideError as exc:
        log.error("sobreescrituras del proyecto inválidas: %s", exc)
        status.write("consolidate", status.FALLO, started=t0,
                     details={"error": f"overrides de {project}: {exc}", "uso": True})
        return 0

    try:
        from .prepare import load_config
        cfg = load_config(ov_dir)
        groups = cfg.get("weblogic_provee")
        if groups is not None and not (isinstance(groups, list) and all(isinstance(g, str) for g in groups)):
            raise ValueError("weblogic_provee debe ser una lista de prefijos de groupId")
    except Exception as exc:  # noqa: BLE001
        log.error("warscan.yaml inválido: %s", exc)
        status.write("consolidate", status.FALLO, started=t0,
                     details={"error": "warscan.yaml inválido", "uso": True})
        return 0

    hits, problems = depagg.load_hits(work)
    rows = depagg.merge(hits)
    ctx = depagg.Context.load(work, tuple(groups) if groups is not None else None)
    depagg.apply_rules(rows, ctx)
    ov_summary = overrides.apply(rows, rules, depagg.today())
    for r in rows:
        r.fixed_suggested = depagg.pick_fixed(r.version, r.fixed)
    items = depagg.build_findings(rows)
    findings.write(work, "deps", items)
    findings.write(work, "front-libs", depagg.build_front_findings(rows))
    (work / "cve_detalle.json").write_text(
        json.dumps([r.as_dict() for r in rows], ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    summary = depagg.summarize(rows)
    summary["hallazgos_dep"] = len(items)
    summary["g04_disponible"] = ctx.unreferenced is not None
    (work / "cve_resumen.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    for e in ov_summary["vencidas"]:
        log.warning("override P-%02d vencido el %s: se ignora", e["regla"], e["expires"])
    if ov_summary["bloqueadas_por_kev"]:
        log.warning("%d filas: override ignorado porque el CVE está en KEV",
                    ov_summary["bloqueadas_por_kev"])
    for p in problems:
        log.error("salida ilegible: %s", p)

    # Fase 5: hallazgos de código, modelo canónico y validación de esquema.
    code_items, checklist = codefind.build(work)
    mnt = codefind.maintainability(work)
    findings.write(work, "code", code_items + ([mnt] if mnt else []))
    try:
        doc = canonical.build(work, paths.db(), project, ov_file, checklist)
    except canonical.ManualError as exc:
        log.error("hallazgos manuales inválidos: %s", exc)
        status.write("consolidate", status.FALLO, started=t0,
                     details={"error": f"overrides de {project}: {exc}", "uso": True})
        return 0
    schema_errors = validate.findings_errors(doc)
    (work / "findings.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    for e in schema_errors:
        log.error("findings.json no cumple el esquema: %s", e)
        problems.append(f"esquema: {e}")

    deps_state = status.read_all().get("deps", {}).get("resultado")
    details = {"resumen": summary, "overrides": {**ov_summary,
                                                  "archivo": ov_file.name if ov_file else None,
                                                  "proyecto": project},
               "estado_deps": deps_state, "salidas_ilegibles": problems,
               "hallazgos": doc["resumen"]["hallazgos"], "por_severidad": doc["resumen"]["por_severidad"],
               "verificacion_manual": [c["id"] for c in doc["verificacion_manual"]]}
    result = status.FALLO if problems else status.OK
    if problems:
        details["error"] = f"{len(problems)} salidas de herramientas ilegibles"
    status.write("consolidate", result, started=t0, details=details)
    log.info("consolidate: %d filas CVE×librería, %d CVE distintos, %d hallazgos DEP",
             summary["filas_cve_libreria"], summary["cve_distintos"], len(items))
    return 0
